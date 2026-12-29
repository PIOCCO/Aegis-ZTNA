package identity

import (
	"context"
)

type contextKey struct{}

var identityContextKey = contextKey{}

// WithIdentity returns a new context carrying the verified ClientIdentity.
func WithIdentity(ctx context.Context, id *ClientIdentity) context.Context {
	return context.WithValue(ctx, identityContextKey, id)
}

// FromContext retrieves the verified ClientIdentity from the context, if present.
func FromContext(ctx context.Context) (*ClientIdentity, bool) {
	if ctx == nil {
		return nil, false
	}
	id, ok := ctx.Value(identityContextKey).(*ClientIdentity)
	return id, ok && id != nil
}
