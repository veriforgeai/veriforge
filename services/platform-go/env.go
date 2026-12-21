package main

import (
	"net/http"
	"os"
	"strings"
)

// mergevetGetenv reads configuration under the public MERGEVET_* name,
// falling back to the legacy VERIFORGE_* name so existing deployments keep
// working unchanged. Public docs only ever show the MERGEVET_* names.
func mergevetGetenv(name string) string {
	if strings.HasPrefix(name, "VERIFORGE_") {
		if value := os.Getenv("MERGEVET_" + strings.TrimPrefix(name, "VERIFORGE_")); value != "" {
			return value
		}
	}
	return os.Getenv(name)
}

// tenantHeader reads the tenant header under its public name, accepting
// the legacy header from older clients.
func tenantHeader(r *http.Request) string {
	if value := r.Header.Get("X-MergeVet-Tenant"); value != "" {
		return value
	}
	return r.Header.Get("X-Veriforge-Tenant")
}
