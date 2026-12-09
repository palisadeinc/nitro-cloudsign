package configblob

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/require"
)

// The callback inspects the SDK request without making a network call.
type encryptFunc func(context.Context, *kms.EncryptInput, ...func(*kms.Options)) (*kms.EncryptOutput, error)

func (f encryptFunc) Encrypt(ctx context.Context, in *kms.EncryptInput, opts ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	return f(ctx, in, opts...)
}

func TestKMSWrapper(t *testing.T) {
	key := [32]byte{1, 2, 3}
	for _, name := range []string{"success", "error", "nil output", "wrong key", "missing key", "empty blob", "oversize blob"} {
		t.Run(name, func(t *testing.T) {
			sentinel := errors.New("KMS refused")
			wrapper := KMSWrapper{Client: encryptFunc(func(_ context.Context, in *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
				require.Equal(t, testARN, aws.ToString(in.KeyId))
				require.Equal(t, key[:], in.Plaintext)
				require.Equal(t, map[string]string{"purpose": KeyPurpose}, in.EncryptionContext)
				require.Equal(t, types.EncryptionAlgorithmSpecSymmetricDefault, in.EncryptionAlgorithm)
				out := &kms.EncryptOutput{KeyId: aws.String(testARN), CiphertextBlob: []byte("wrapped")}
				switch name {
				case "error":
					return nil, sentinel
				case "nil output":
					return nil, nil
				case "wrong key":
					out.KeyId = aws.String("wrong")
				case "missing key":
					out.KeyId = nil
				case "empty blob":
					out.CiphertextBlob = nil
				case "oversize blob":
					out.CiphertextBlob = make([]byte, 6145)
				}
				return out, nil
			})}
			got, err := wrapper.Wrap(t.Context(), testARN, key, map[string]string{"purpose": KeyPurpose})
			if name == "success" {
				require.NoError(t, err)
				require.Equal(t, []byte("wrapped"), got)
			} else {
				require.Error(t, err)
				require.Nil(t, got)
			}
			if name == "error" {
				require.ErrorIs(t, err, sentinel)
			}
		})
	}
	_, err := (KMSWrapper{}).Wrap(t.Context(), testARN, key, keyContext())
	require.Error(t, err)
}
