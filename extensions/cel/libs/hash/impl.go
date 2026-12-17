package hash

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"

	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/kyverno/sdk/extensions/cel/utils"
)

type impl struct {
	types.Adapter
}

// Deprecated: sha1_string implements the deprecated sha1() and hash.sha1() CEL functions; use sha256_string (hash.sha256()) instead.
func (c *impl) sha1_string(arg ref.Val) ref.Val {
	if value, err := utils.ConvertToNative[string](arg); err != nil {
		return types.WrapErr(err)
	} else {
		hasher := sha1.New()
		hasher.Write([]byte(value))

		return c.NativeToValue(hex.EncodeToString(hasher.Sum(nil)))
	}
}

func (c *impl) sha256_string(arg ref.Val) ref.Val {
	if value, err := utils.ConvertToNative[string](arg); err != nil {
		return types.WrapErr(err)
	} else {
		hasher := sha256.New()
		hasher.Write([]byte(value))

		return c.NativeToValue(hex.EncodeToString(hasher.Sum(nil)))
	}
}

// Deprecated: md5_string implements the deprecated md5() and hash.md5() CEL functions; use sha256_string (hash.sha256()) instead.
func (c *impl) md5_string(arg ref.Val) ref.Val {
	if value, err := utils.ConvertToNative[string](arg); err != nil {
		return types.WrapErr(err)
	} else {
		hasher := md5.New()
		hasher.Write([]byte(value))

		return c.NativeToValue(hex.EncodeToString(hasher.Sum(nil)))
	}
}
