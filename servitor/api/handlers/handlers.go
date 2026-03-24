package handlers

import (
	"net/http"

	"github.com/palisadeinc/nitro-cloudsign/servitor/attestation"
)

func Handler(config map[string]string) (http.Handler, error) {
	cHandler, err := newConfigHandler(config)
	if err != nil {
		return nil, err
	}

	// Build the attestation cache backed by the production NSM client.
	// HIGH_PERFORMANCE mode is the default: responses are cached for up to
	// HPCacheMaxAge (2h50m) to bound NSM call rate under high signing throughput.
	nsmClient := attestation.NewNSMClient()
	attCache := attestation.NewAttestationCache(nsmClient, attestation.PerformanceModeHighPerf)
	attHandler := NewAttestationHandler(attCache)

	mux := http.NewServeMux()
	mux.HandleFunc("/config", cHandler.Handler)
	mux.HandleFunc("/v1/attest", attHandler.Handler)
	return mux, nil
}
