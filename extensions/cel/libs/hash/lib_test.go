package hash

import (
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/kyverno/sdk/extensions/cel/compiler"
	"github.com/stretchr/testify/assert"
)

func TestLib(t *testing.T) {
	base, err := compiler.NewBaseEnv()
	assert.NoError(t, err)
	assert.NotNil(t, base)
	options := []cel.EnvOption{
		Lib(Latest()),
	}
	env, err := base.Extend(options...)
	assert.NoError(t, err)
	assert.NotNil(t, env)
}

func Test_lib_LibraryName(t *testing.T) {
	var l lib
	assert.Equal(t, libraryName, l.LibraryName())
}

func TestLibDeprecatedFunctionDocs(t *testing.T) {
	base, err := compiler.NewBaseEnv()
	assert.NoError(t, err)
	env, err := base.Extend(Lib(Latest()))
	assert.NoError(t, err)

	funcs := env.Functions()

	assert.Contains(t, funcs["sha1"].Description(), "Deprecated")
	assert.Contains(t, funcs["sha1"].Description(), "sha256()")

	assert.Contains(t, funcs["md5"].Description(), "Deprecated")
	assert.Contains(t, funcs["md5"].Description(), "sha256()")

	assert.Contains(t, funcs["hash.sha1"].Description(), "Deprecated")
	assert.Contains(t, funcs["hash.sha1"].Description(), "hash.sha256()")

	assert.Contains(t, funcs["hash.md5"].Description(), "Deprecated")
	assert.Contains(t, funcs["hash.md5"].Description(), "hash.sha256()")

	assert.NotContains(t, funcs["sha256"].Description(), "Deprecated")
	assert.NotContains(t, funcs["hash.sha256"].Description(), "Deprecated")
}
