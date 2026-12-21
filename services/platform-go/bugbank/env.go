package bugbank

import (
	"os"
	"strings"
)

// mergevetGetenv reads MERGEVET_* first, falling back to legacy
// VERIFORGE_* so existing deployments keep working.
func mergevetGetenv(name string) string {
	if strings.HasPrefix(name, "VERIFORGE_") {
		if value := os.Getenv("MERGEVET_" + strings.TrimPrefix(name, "VERIFORGE_")); value != "" {
			return value
		}
	}
	return os.Getenv(name)
}
