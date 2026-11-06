package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/safegrd/cli/pkg/config"
	"github.com/safegrd/cli/pkg/model"
	"github.com/spf13/cobra"
)

func newLoginCmd() *cobra.Command {
	var (
		token     string
		noBrowser bool
	)

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in to the remote server, in a browser or with an access token",
		Long: `Signs this CLI in to the remote server and saves the token in the config.

By default it prints a URL and a code, and opens the URL in a browser, which
shows the same code for you to check before you approve. In CI or on a host with no browser, pass a personal access token from
Tokens in the console: --token env:SAFEGRD_TOKEN (or file:/path, or the token itself).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			serverURL := resolveServerURL()

			if err := refuseInsecurePersonalToken(serverURL); err != nil {
				return err
			}

			// An enrolled host authenticates as its node. Writing a personal
			// token over that one would leave the daemon unable to fetch the
			// credentials and key the remote server holds for it, which only a
			// node token may fetch. Two node tokens are not worth keeping: a
			// trial's nobody signed up for, which the host leaves to enroll
			// as a new node, and one the server no longer accepts.
			standing, trial := nodeTokenStanding(cmd.Context(), serverURL, cfg)
			if standing == tokenLive {
				if err := refuseOverNodeToken(cfg); err != nil {
					return err
				}
			}

			// Mode 1: Direct API Key / Personal Access Token provided
			token, err := ResolveSecretRef("token", token)
			if err != nil {
				return err
			}
			if token != "" {
				fmt.Printf("Checking the token with %s\n", serverURL)
				profile, err := fetchProfile(serverURL, token)
				if err != nil {
					return fmt.Errorf("token verification failed: %w", err)
				}

				cfg.ServerURL = serverURL
				cfg.ServerToken = token
				leaveNodeToken(cfg, standing, trial)
				targetConfig, err := saveConfig()
				if err != nil {
					return err
				}

				fmt.Printf("Signed in as '%s'\n", profile)
				fmt.Printf("Saved to %s\n", targetConfig)
				return nil
			}

			// Mode 2: Interactive Browser Device Flow
			return loginInBrowser(cmd.Context(), serverURL, noBrowser, standing, trial)
		},
	}

	cmd.Flags().StringVar(&token, "token", "", "Personal access token (sg_pat_...), as env:VAR, file:/path or the token")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "Do not attempt to open browser automatically")

	return cmd
}

// loginInBrowser is the browser sign-in: it prints a URL and a code, waits
// for the person to approve it, and saves the token it gets to the config.
// standing and trial are what the remote server said of the node token the
// config holds, which the sign-in replaces. enroll runs it too, when it finds
// no credential and a person at the terminal.
func loginInBrowser(parent context.Context, serverURL string, noBrowser bool, standing tokenStanding, trial *model.TryStatus) error {
	fmt.Printf("Signing in to %s\n", serverURL)

	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "POST", serverURL+"/api/v1/auth/cli/session", nil)
	if err != nil {
		return err
	}
	// The approving page shows this, so the person can tell their own
	// sign-in from one someone else started.
	req.Header.Set("User-Agent", UserAgent())
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return serverFailure(fmt.Errorf("could not reach %s: %w", serverURL, err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		err := fmt.Errorf("%s refused to start a sign-in (HTTP %d)", serverURL, resp.StatusCode)
		if resp.StatusCode >= 500 {
			return serverFailure(err)
		}
		return err
	}

	var session model.CLISession
	if err := json.NewDecoder(resp.Body).Decode(&session); err != nil {
		return fmt.Errorf("could not read the sign-in session from %s: %w", serverURL, err)
	}

	if session.DeviceCode == "" {
		return fmt.Errorf("%s did not answer a device code: it is older than this CLI. Sign in with --token instead", serverURL)
	}
	// The URL names the sign-in, and carries the code in its fragment,
	// which a browser never sends to a server: the page shows it to be
	// checked against this terminal. The token is collected with the
	// device code, which never leaves this process, so whoever sees the
	// URL cannot collect the token.
	authURL := fmt.Sprintf("%s/auth/cli?session=%s#code=%s", serverURL, session.SessionID, url.QueryEscape(session.UserCode))

	remote := isRemoteSession()

	fmt.Printf("\nCode: %s\n\n", ansi("1;36", session.UserCode))
	if remote {
		// Over SSH or PuTTY the browser is on the operator's own
		// machine, not this one, so say where to open it.
		fmt.Printf("Open this URL in a browser on any device, such as the machine you are\n")
		fmt.Printf("connecting from, and check it shows the same code:\n\n  %s\n\n", ansi("4;34", authURL))
	} else {
		fmt.Printf("Open this URL in your browser and check it shows the same code:\n\n  %s\n\n", ansi("4;34", authURL))
	}

	// Never launch a browser on a remote host: xdg-open there either
	// fails or starts a text browser such as w3m inside the SSH
	// session, which takes over the terminal the code is printed in.
	if !noBrowser && !remote {
		if err := openBrowser(authURL); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not open a browser here (%v). Open the URL above by hand.\n\n", err)
		}
	}

	fmt.Print("Waiting for you to approve the sign-in in the browser")

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			fmt.Println()
			if parent.Err() != nil {
				return parent.Err()
			}
			return fmt.Errorf("the sign-in was not approved within 5 minutes. Run 'safegrd login' again")
		case <-ticker.C:
			fmt.Print(".")
			body, _ := json.Marshal(model.CLISessionPoll{SessionID: session.SessionID, DeviceCode: session.DeviceCode})
			pollReq, _ := http.NewRequestWithContext(ctx, "POST", serverURL+"/api/v1/auth/cli/session/poll", bytes.NewReader(body))
			pollReq.Header.Set("Content-Type", "application/json")
			pollReq.Header.Set("User-Agent", UserAgent())
			pollResp, err := client.Do(pollReq)
			if err != nil {
				continue
			}

			var pollSession model.CLISession
			decodeErr := json.NewDecoder(pollResp.Body).Decode(&pollSession)
			pollResp.Body.Close()
			if pollResp.StatusCode == http.StatusNotFound {
				fmt.Println()
				return fmt.Errorf("%s no longer knows this sign-in. Run 'safegrd login' again", serverURL)
			}
			if pollResp.StatusCode != http.StatusOK || decodeErr != nil {
				continue // a busy or restarting server; the next tick asks again
			}
			if pollSession.Status == model.CLISessionStatusExpired {
				fmt.Println()
				return fmt.Errorf("the sign-in expired before it was approved. Run 'safegrd login' again")
			}

			if pollSession.Status == model.CLISessionStatusAuthorized && pollSession.Token != "" {
				fmt.Println("\n\nSigned in.")

				cfg.ServerURL = serverURL
				cfg.ServerToken = pollSession.Token
				leaveNodeToken(cfg, standing, trial)

				targetConfig, err := saveConfig()
				if err != nil {
					return err
				}

				fmt.Printf("   User:   %s\n", pollSession.UserEmail)
				fmt.Printf("   Token:  %s\n", maskToken(pollSession.Token))
				if pollSession.TokenExpiresAt != nil {
					fmt.Printf("   Expires: %s. Run 'safegrd login' again after that.\n", pollSession.TokenExpiresAt.Local().Format("2006-01-02"))
				}
				fmt.Printf("Saved to %s\n", targetConfig)
				return nil
			}
		}
	}
}

// tokenStanding is what the remote server says of the node token a config
// holds, which decides whether a login or an enrollment may replace it.
type tokenStanding int

const (
	tokenLive  tokenStanding = iota // an enrolled host's, or unknown: kept
	tokenTrial                      // a trial nobody signed up for
	tokenDead                       // refused by the server: nothing to keep
)

// nodeTokenStanding asks the remote server about the node token in c. Only
// an answer decides: a server that cannot be reached leaves the token live.
func nodeTokenStanding(ctx context.Context, serverURL string, c *config.CLIConfig) (tokenStanding, *model.TryStatus) {
	if c == nil || c.NodeID == "" || !strings.HasPrefix(c.ServerToken, "sg_tok_") {
		return tokenLive, nil
	}
	var st model.TryStatus
	code, err := tryCall(ctx, serverURL, c.ServerToken, http.MethodGet, "/status", nil, &st)
	switch {
	case err == nil && st.State == "unclaimed":
		return tokenTrial, &st
	case code == http.StatusUnauthorized || code == http.StatusNotFound:
		return tokenDead, nil
	}
	return tokenLive, nil
}

// leaveNodeToken says what happens to the node token a login or an
// enrollment replaces. A trial's node stays with the trial, which is deleted
// at its deadline, so the host forgets it and enrolls as a new node; its key
// and surfaces stay. A dead token's node id is kept, so enrolling registers
// the same host again.
func leaveNodeToken(c *config.CLIConfig, standing tokenStanding, trial *model.TryStatus) {
	switch standing {
	case tokenTrial:
		fmt.Printf("This host leaves its trial (node %s). The trial backup is deleted at %s.\n",
			c.NodeID, trial.TrialUntil.Local().Format(trialTimeLayout))
		c.NodeID, c.ProjectID = "", ""
	case tokenDead:
		fmt.Printf("The remote server no longer accepts this host's node token, so it is replaced.\n")
	}
}

// refuseOverNodeToken stops a login from replacing the node token of an
// enrolled host. The login still works from a separate config.
func refuseOverNodeToken(c *config.CLIConfig) error {
	if c == nil || !strings.HasPrefix(c.ServerToken, "sg_tok_") {
		return nil
	}
	node := c.NodeID
	if node == "" {
		node = "a node"
	}
	return fmt.Errorf("this host is enrolled as %s, and its config holds that node's token.\n"+
		"  Logging in would replace it, and the daemon could no longer fetch the credentials\n"+
		"  and key the remote server holds for this host.\n"+
		"  To use your account here, keep it in its own config:\n"+
		"    safegrd --config ~/.safegrd/operator.yaml login\n"+
		"  Nothing was changed", node)
}

func fetchProfile(serverURL, token string) (string, error) {
	req, err := http.NewRequest("GET", serverURL+"/api/v1/auth/me", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", serverFailure(fmt.Errorf("could not reach %s: %w", serverURL, err))
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 {
		return "", serverFailure(fmt.Errorf("%s answered HTTP %d", serverURL, resp.StatusCode))
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("invalid token (HTTP %d)", resp.StatusCode)
	}

	var data map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return "", err
	}

	if email, ok := data["email"].(string); ok {
		return email, nil
	}
	if name, ok := data["name"].(string); ok {
		return name, nil
	}
	return "authenticated user", nil
}

// isRemoteSession reports whether there is no local browser to open: a login
// over SSH, or a Linux host with no graphical session (a server, a container).
func isRemoteSession() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CLIENT") != "" {
		return true
	}
	if runtime.GOOS == "linux" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return true
	}
	return false
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	default:
		return nil
	}
	return cmd.Start()
}
