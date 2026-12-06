package main

import (
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"
)

// cut は、文字列を n 文字までに切る。
func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// jwkInfo は、JWKS の鍵 1 つから、鍵の種類を取り出す。
func jwkInfo(key map[string]any) JWK {
	text := func(name string) string {
		s, _ := key[name].(string)
		return cut(s, 32)
	}
	k := JWK{Kty: text("kty"), Crv: text("crv"), Alg: text("alg"), Use: text("use")}
	if n, ok := key["n"].(string); ok && k.Kty == "RSA" {
		if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(n, "=")); err == nil {
			k.Bits = new(big.Int).SetBytes(raw).BitLen()
		}
	}
	switch {
	case k.Kty == "EC" && k.Crv != "":
		k.Label = k.Crv
	case k.Kty == "EC":
		k.Label = "楕円曲線（種類はわからない）"
	case k.Kty == "RSA" && k.Bits > 0:
		k.Label = fmt.Sprintf("RSA %d ビット", k.Bits)
	case k.Kty == "RSA":
		k.Label = "RSA"
	case k.Crv != "":
		k.Label = k.Crv
	case k.Kty != "":
		k.Label = k.Kty
	default:
		k.Label = "わからない"
	}
	k.P256 = (k.Kty == "EC" && k.Crv == "P-256") || k.Alg == "ES256"
	return k
}

// parseJWKS は、JWKS（鍵の一覧）を読む。JWKS の形でなければ ok が false。
func parseJWKS(v any) (keys []JWK, ok bool) {
	obj, _ := v.(map[string]any)
	list, isList := obj["keys"].([]any)
	if !isList {
		return nil, false
	}
	if len(list) > 100 {
		list = list[:100]
	}
	keys = []JWK{}
	for _, item := range list {
		if key, isKey := item.(map[string]any); isKey {
			keys = append(keys, jwkInfo(key))
		}
	}
	return keys, true
}

// checkKeys は、サイトが決まった場所で公開している署名用の鍵（JWKS）を読む。
func checkKeys(host string, port int, timeout time.Duration, get getFunc) *KeysResult {
	result := &KeysResult{SigningAlgs: []string{}, Sources: []KeySource{}}
	base := "https://" + host
	if port != 443 {
		base += fmt.Sprintf(":%d", port)
	}
	var urls []string
	reached := false
	fetch := func(u string) any {
		status, body, errText := get(u, timeout, httpBodyLimit, "application/json")
		reached = reached || status > 0
		if errText != "" || status != http.StatusOK {
			return nil
		}
		return loadJSON(body)
	}

	if conf, ok := fetch(base + "/.well-known/openid-configuration").(map[string]any); ok {
		if algs, ok := conf["id_token_signing_alg_values_supported"].([]any); ok {
			if len(algs) > 20 {
				algs = algs[:20]
			}
			for _, a := range algs {
				if s, ok := a.(string); ok {
					result.SigningAlgs = append(result.SigningAlgs, cut(s, 32))
				}
			}
		}
		if uri, ok := conf["jwks_uri"].(string); ok && strings.HasPrefix(strings.ToLower(uri), "https://") && len([]rune(uri)) <= 2000 {
			urls = append(urls, uri)
		}
	}
	if fallback := base + "/.well-known/jwks.json"; !slices.Contains(urls, fallback) {
		urls = append(urls, fallback)
	}

	for _, u := range urls {
		if keys, ok := parseJWKS(fetch(u)); ok && len(keys) > 0 {
			result.Sources = append(result.Sources, KeySource{URL: u, Keys: keys})
			for _, k := range keys {
				result.P256 = result.P256 || k.P256
			}
		}
	}
	result.Found = len(result.Sources) > 0
	if !reached {
		result.Error = "つながりませんでした"
	}
	return result
}
