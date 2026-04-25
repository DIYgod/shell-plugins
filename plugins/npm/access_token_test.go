package npm

import (
	"testing"

	"github.com/1Password/shell-plugins/sdk"
	"github.com/1Password/shell-plugins/sdk/plugintest"
	"github.com/1Password/shell-plugins/sdk/schema/fieldname"
	"github.com/stretchr/testify/assert"
)

func TestAccessTokenProvisioner(t *testing.T) {
	plugintest.TestProvisioner(t, AccessToken().DefaultProvisioner, map[string]plugintest.ProvisionCase{
		"default registry": {
			ItemFields: map[sdk.FieldName]string{
				fieldname.Token: "npm_E5xVf7VuJ31b0lBmlEXAMPLE",
			},
			CommandLine: []string{"npm", "whoami"},
			ExpectedOutput: sdk.ProvisionOutput{
				CommandLine: []string{"npm", "whoami"},
				Environment: map[string]string{
					npmUserConfigEnvVar: "/tmp/.npmrc",
				},
				Files: map[string]sdk.OutputFile{
					"/tmp/.npmrc": {
						Contents: []byte("//registry.npmjs.org/:_authToken=npm_E5xVf7VuJ31b0lBmlEXAMPLE\n"),
					},
				},
			},
		},
		"custom registry": {
			ItemFields: map[sdk.FieldName]string{
				fieldname.Token: "npm_E5xVf7VuJ31b0lBmlEXAMPLE",
				fieldname.URL:   "https://npm.pkg.github.com/",
			},
			CommandLine: []string{"npm", "publish", "--userconfig=~/.npmrc"},
			ExpectedOutput: sdk.ProvisionOutput{
				CommandLine: []string{"npm", "publish", "--userconfig=/tmp/.npmrc"},
				Environment: map[string]string{
					npmUserConfigEnvVar: "/tmp/.npmrc",
				},
				Files: map[string]sdk.OutputFile{
					"/tmp/.npmrc": {
						Contents: []byte("//npm.pkg.github.com/:_authToken=npm_E5xVf7VuJ31b0lBmlEXAMPLE\n"),
					},
				},
			},
		},
	})
}

func TestAccessTokenImporter(t *testing.T) {
	plugintest.TestImporter(t, AccessToken().Importer, map[string]plugintest.ImportCase{
		"environment": {
			Environment: map[string]string{
				"NPM_TOKEN": "npm_E5xVf7VuJ31b0lBmlEXAMPLE",
			},
			ExpectedCandidates: []sdk.ImportCandidate{
				{
					Fields: map[sdk.FieldName]string{
						fieldname.Token: "npm_E5xVf7VuJ31b0lBmlEXAMPLE",
					},
				},
			},
		},
		"config file": {
			Files: map[string]string{
				"~/.npmrc": plugintest.LoadFixture(t, "npmrc"),
			},
			ExpectedCandidates: []sdk.ImportCandidate{
				{
					Fields: map[sdk.FieldName]string{
						fieldname.Token: "npm_E5xVf7VuJ31b0lBmlEXAMPLE",
						fieldname.URL:   "https://registry.npmjs.org/",
					},
					NameHint: "registry.npmjs.org",
				},
				{
					Fields: map[sdk.FieldName]string{
						fieldname.Token: "npm_ghp9qjvNTcx2nfEXAMPLE",
						fieldname.URL:   "https://npm.pkg.github.com/",
					},
					NameHint: "npm.pkg.github.com",
				},
			},
		},
	})
}

func TestNpmrcWithToken(t *testing.T) {
	existing := []byte("registry=https://registry.npmjs.org/\n@scope:registry=https://npm.pkg.github.com/\n//registry.npmjs.org/:_authToken=old-token\n")

	actual := npmrcWithToken(existing, "//registry.npmjs.org/:_authToken", "new-token")

	assert.Equal(t, "registry=https://registry.npmjs.org/\n@scope:registry=https://npm.pkg.github.com/\n//registry.npmjs.org/:_authToken=new-token\n", string(actual))
}

func TestAuthTokenConfigKey(t *testing.T) {
	key, err := authTokenConfigKey("https://registry.example.com/path")

	assert.NoError(t, err)
	assert.Equal(t, "//registry.example.com/path/:_authToken", key)
}

func TestGetUserConfigValueAndNewArgs(t *testing.T) {
	existingPath, args := getUserConfigValueAndNewArgs([]string{"npm", "publish", "--userconfig", "~/.npmrc"}, "/tmp/.npmrc")

	assert.Equal(t, "~/.npmrc", existingPath)
	assert.Equal(t, []string{"npm", "publish", "--userconfig", "/tmp/.npmrc"}, args)
}
