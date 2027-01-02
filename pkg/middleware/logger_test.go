package middleware

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLogHeaderFilter(t *testing.T) {
	headers := func() http.Header {
		h := make(http.Header)
		h.Set("Authorization", "secret")
		h.Set("Proxy-Authorization", "secret")
		h.Set("Cookie", "secret")
		h.Set("Set-Cookie", "secret")
		h.Set("X-Request-Id", "abc")
		return h
	}

	t.Run("default redacts credentials", func(t *testing.T) {
		filter := newLogHeaderFilter(nil, nil)

		got := filter.Filter(headers())

		assert.Equal(t, http.Header{"X-Request-Id": {"abc"}}, got)
	})

	t.Run("allow list opts a credential back in", func(t *testing.T) {
		filter := newLogHeaderFilter([]string{"authorization", "x-request-id"}, nil)

		got := filter.Filter(headers())

		assert.Equal(t, http.Header{
			"Authorization": {"secret"},
			"X-Request-Id":  {"abc"},
		}, got)
	})

	t.Run("explicit block list replaces the default", func(t *testing.T) {
		filter := newLogHeaderFilter(nil, []string{"x-request-id"})

		got := filter.Filter(headers())

		assert.Equal(t, http.Header{
			"Authorization":       {"secret"},
			"Proxy-Authorization": {"secret"},
			"Cookie":              {"secret"},
			"Set-Cookie":          {"secret"},
		}, got)
	})
}
