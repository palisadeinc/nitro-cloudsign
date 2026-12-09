package configblob

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// KMSEncrypter is the admin-side SDK boundary. Tests supply a local fake.
type KMSEncrypter interface {
	Encrypt(context.Context, *kms.EncryptInput, ...func(*kms.Options)) (*kms.EncryptOutput, error)
}

// KMSWrapper uses ordinary kms:Encrypt under the provisioning principal.
// It must never be used to unwrap keys in the enclave.
type KMSWrapper struct{ Client KMSEncrypter }

func (w KMSWrapper) Wrap(ctx context.Context, keyARN string, key [32]byte, encryptionContext map[string]string) ([]byte, error) {
	defer clear(key[:])
	if w.Client == nil {
		return nil, errors.New("configblob: KMS encrypt client is required")
	}
	out, err := w.Client.Encrypt(ctx, &kms.EncryptInput{KeyId: aws.String(keyARN), Plaintext: key[:], EncryptionContext: encryptionContext, EncryptionAlgorithm: types.EncryptionAlgorithmSpecSymmetricDefault})
	if err != nil {
		return nil, fmt.Errorf("configblob: KMS Encrypt: %w", err)
	}
	if out == nil || aws.ToString(out.KeyId) != keyARN {
		return nil, errors.New("configblob: KMS Encrypt returned a different key ARN")
	}
	if len(out.CiphertextBlob) == 0 || len(out.CiphertextBlob) > maxWrappedKeySize {
		return nil, errors.New("configblob: KMS Encrypt returned an invalid wrapped key length")
	}
	return out.CiphertextBlob, nil
}
