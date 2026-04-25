package npm

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/1Password/shell-plugins/sdk"
	"github.com/1Password/shell-plugins/sdk/importer"
	"github.com/1Password/shell-plugins/sdk/schema"
	"github.com/1Password/shell-plugins/sdk/schema/credname"
	"github.com/1Password/shell-plugins/sdk/schema/fieldname"
)

const (
	defaultRegistryURL    = "https://registry.npmjs.org/"
	npmUserConfigEnvVar   = "NPM_CONFIG_USERCONFIG"
	npmUserConfigFilename = ".npmrc"
)

func AccessToken() schema.CredentialType {
	return schema.CredentialType{
		Name:          credname.AccessToken,
		DocsURL:       sdk.URL("https://docs.npmjs.com/creating-and-viewing-access-tokens"),
		ManagementURL: sdk.URL("https://www.npmjs.com/settings/tokens"),
		Fields: []schema.CredentialField{
			{
				Name:                fieldname.Token,
				MarkdownDescription: "Access token used to authenticate to the npm registry.",
				Secret:              true,
			},
			{
				Name:                fieldname.URL,
				MarkdownDescription: "Registry URL to authenticate to. Defaults to 'https://registry.npmjs.org/'.",
				Optional:            true,
			},
		},
		DefaultProvisioner: npmProvisioner{},
		Importer: importer.TryAll(
			importer.TryAllEnvVars(fieldname.Token, "NPM_TOKEN", "NODE_AUTH_TOKEN", "NPM_CONFIG__AUTH_TOKEN"),
			TryNpmConfigFile(),
		),
	}
}

type npmProvisioner struct{}

func (p npmProvisioner) Provision(ctx context.Context, in sdk.ProvisionInput, out *sdk.ProvisionOutput) {
	token := strings.TrimSpace(in.ItemFields[fieldname.Token])
	if token == "" {
		out.AddError(fmt.Errorf("no value present in the item for field '%s'", fieldname.Token))
		return
	}

	authTokenKey, err := authTokenConfigKey(in.ItemFields[fieldname.URL])
	if err != nil {
		out.AddError(err)
		return
	}

	provisionedConfigFilePath := in.FromTempDir(npmUserConfigFilename)
	existingConfigFilePath, newArgs := getUserConfigValueAndNewArgs(out.CommandLine, provisionedConfigFilePath)
	out.CommandLine = newArgs

	if existingConfigFilePath == "" {
		existingConfigFilePath = filepath.Join(in.HomeDir, npmUserConfigFilename)
	}
	existingConfigFilePath = expandHomeDir(existingConfigFilePath, in.HomeDir)

	var existingContents []byte
	existingContents, err = os.ReadFile(existingConfigFilePath)
	if err != nil && !os.IsNotExist(err) {
		out.AddError(err)
		return
	}

	newContents := npmrcWithToken(existingContents, authTokenKey, token)
	out.AddSecretFile(provisionedConfigFilePath, newContents)
	out.AddEnvVar(npmUserConfigEnvVar, provisionedConfigFilePath)
}

func (p npmProvisioner) Deprovision(ctx context.Context, in sdk.DeprovisionInput, out *sdk.DeprovisionOutput) {
	// No-op. The provisioned npmrc is written to the temporary plugin directory.
}

func (p npmProvisioner) Description() string {
	return "Provision npm access token through a temporary npmrc file"
}

func TryNpmConfigFile() sdk.Importer {
	return importer.TryFile("~/.npmrc", func(ctx context.Context, contents importer.FileContents, in sdk.ImportInput, out *sdk.ImportAttempt) {
		var registryURL string
		for _, entry := range parseNpmrcEntries(contents) {
			if entry.key == "registry" && entry.value != "" {
				registryURL = entry.value
			}
		}

		for _, entry := range parseNpmrcEntries(contents) {
			if !isAuthTokenConfigKey(entry.key) || !isLiteralToken(entry.value) {
				continue
			}

			fields := map[sdk.FieldName]string{
				fieldname.Token: entry.value,
			}

			candidateRegistryURL := registryURL
			if strings.HasSuffix(entry.key, ":_authToken") {
				candidateRegistryURL = registryURLFromAuthTokenKey(entry.key)
			}
			if candidateRegistryURL != "" {
				fields[fieldname.URL] = normalizeRegistryURL(candidateRegistryURL)
			}

			candidate := sdk.ImportCandidate{
				Fields: fields,
			}
			if fields[fieldname.URL] != "" {
				if host := registryHost(fields[fieldname.URL]); host != "" {
					candidate.NameHint = importer.SanitizeNameHint(host)
				}
			}

			out.AddCandidate(candidate)
		}
	})
}

type npmrcEntry struct {
	key   string
	value string
}

func parseNpmrcEntries(contents []byte) []npmrcEntry {
	var entries []npmrcEntry
	lines := bytes.Split(normalizeNewlines(contents), []byte("\n"))
	for _, rawLine := range lines {
		line := strings.TrimSpace(string(rawLine))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}

		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		value = strings.Trim(value, `"'`)
		if key == "" || value == "" {
			continue
		}

		entries = append(entries, npmrcEntry{
			key:   key,
			value: value,
		})
	}

	return entries
}

func npmrcWithToken(existingContents []byte, authTokenKey string, token string) []byte {
	var lines []string
	trimmedExistingContents := strings.TrimRight(string(normalizeNewlines(existingContents)), "\n")
	if trimmedExistingContents != "" {
		for _, line := range strings.Split(trimmedExistingContents, "\n") {
			if !isAuthTokenConfigLine(line) {
				lines = append(lines, line)
			}
		}
	}

	lines = append(lines, fmt.Sprintf("%s=%s", authTokenKey, token))
	return []byte(strings.Join(lines, "\n") + "\n")
}

func authTokenConfigKey(registry string) (string, error) {
	registry = normalizeRegistryURL(registry)
	parsed, err := url.Parse(registry)
	if err != nil {
		return "", err
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("registry URL must include a host")
	}

	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}

	return fmt.Sprintf("//%s%s:_authToken", parsed.Host, path), nil
}

func normalizeRegistryURL(registry string) string {
	registry = strings.TrimSpace(registry)
	if registry == "" {
		return defaultRegistryURL
	}
	if strings.HasPrefix(registry, "//") {
		registry = "https:" + registry
	}
	if !strings.Contains(registry, "://") {
		registry = "https://" + registry
	}
	return registry
}

func registryURLFromAuthTokenKey(key string) string {
	key = strings.TrimPrefix(key, "//")
	key = strings.TrimSuffix(key, ":_authToken")
	if key == "" {
		return ""
	}
	return normalizeRegistryURL(key)
}

func registryHost(registry string) string {
	parsed, err := url.Parse(normalizeRegistryURL(registry))
	if err != nil {
		return ""
	}
	return parsed.Host
}

func isAuthTokenConfigLine(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
		return false
	}

	key, _, ok := strings.Cut(line, "=")
	if !ok {
		return false
	}
	return isAuthTokenConfigKey(strings.TrimSpace(key))
}

func isAuthTokenConfigKey(key string) bool {
	return key == "_authToken" || strings.HasSuffix(key, ":_authToken")
}

func isLiteralToken(value string) bool {
	return !(strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}"))
}

func normalizeNewlines(contents []byte) []byte {
	return bytes.ReplaceAll(contents, []byte("\r\n"), []byte("\n"))
}

func expandHomeDir(path string, homeDir string) string {
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(homeDir, strings.TrimPrefix(path, "~/"))
	}
	return path
}

func getUserConfigValueAndNewArgs(args []string, newFilePath string) (string, []string) {
	for i, arg := range args {
		if arg == "--userconfig" {
			if i+1 < len(args) {
				existingFilePath := args[i+1]
				args[i+1] = newFilePath
				return existingFilePath, args
			}
			return "", append(args, newFilePath)
		}

		if strings.HasPrefix(arg, "--userconfig=") {
			existingFilePath := strings.TrimPrefix(arg, "--userconfig=")
			args[i] = fmt.Sprintf("--userconfig=%s", newFilePath)
			return existingFilePath, args
		}
	}

	return "", args
}
