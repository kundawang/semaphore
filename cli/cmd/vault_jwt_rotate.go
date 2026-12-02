package cmd

import (
	"fmt"
	"time"

	"github.com/semaphoreui/semaphore/util"
	"github.com/spf13/cobra"
)

var vaultJWTRotateArgs struct {
	retention string
}

func init() {
	vaultJWTRotateCmd.Flags().StringVar(&vaultJWTRotateArgs.retention, "retention", "",
		"How long the previous signing key stays published in /.well-known/jwks.json for "+
			"outstanding tokens (Go duration, e.g. 1h; default: jwt.max_ttl, 24h). "+
			"Use 0s to drop the old key immediately.")
	vaultCmd.AddCommand(vaultJWTRotateCmd)
}

// vaultJWTRotateCmd rotates the task JWT signing key. The old key is retained
// in the JWKS for the retention window so tokens minted before the rotation
// keep verifying until they expire; the new key signs all new tokens. The
// ring is stored encrypted as the jwt_signing_keyring option and every server
// node reloads it within the ring reload interval (15s) or on restart, which
// keeps the procedure safe in High Availability deployments.
var vaultJWTRotateCmd = &cobra.Command{
	Use:   "rotate-jwt-key",
	Short: "Rotate the task JWT signing key, keeping old tokens verifiable",
	Long: `Generate a new ECDSA P-256 key for task JWTs and make it the active
signing key. The previous key remains published at /.well-known/jwks.json
until --retention (default the configured jwt.max_ttl), so tokens minted
before rotation keep verifying within their validity. Project issuers are
stable per project (<jwt.issuer or web root>/project/<project id>), so
renaming a project does not affect token verification.

Run this command against the same database the Semaphore servers use; the
running nodes pick up the new key ring automatically.`,
	Run: func(cmd *cobra.Command, args []string) {
		store := createStore("")
		defer store.Close()

		retention := util.JWTDefaultKeyRetention()
		if vaultJWTRotateArgs.retention != "" {
			parsed, err := time.ParseDuration(vaultJWTRotateArgs.retention)
			if err != nil {
				panic(fmt.Errorf("invalid --retention %q: %w", vaultJWTRotateArgs.retention, err))
			}
			retention = parsed
		}

		ring, err := util.RotateJWTSigningKey(store, retention)
		if err != nil {
			panic(err)
		}

		var previousKid string
		published := 0
		now := time.Now().UTC()
		for i := range ring.Keys {
			k := &ring.Keys[i]
			if k.RetireAt.IsZero() || k.RetireAt.After(now) {
				published++
			}
			if k.Kid != ring.ActiveKID && !k.RetireAt.IsZero() {
				previousKid = k.Kid
			}
		}

		fmt.Println("Task JWT signing key rotated.")
		fmt.Printf("  active kid: %s\n", ring.ActiveKID)
		if previousKid != "" {
			var retire time.Time
			for i := range ring.Keys {
				if ring.Keys[i].Kid == previousKid {
					retire = ring.Keys[i].RetireAt
				}
			}
			fmt.Printf("  previous kid %s retained in JWKS until %s (retention %s)\n",
				previousKid, retire.Format(time.RFC3339), retention)
		}
		fmt.Printf("  JWKS now publishes %d key(s); server nodes reload the ring within %s\n",
			published, "15s")
	},
}
