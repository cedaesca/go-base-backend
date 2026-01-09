package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/bodibly/server/internal/users"
	"github.com/bodibly/server/internal/utils"
	"github.com/golang-jwt/jwt/v4"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
)

type contextKey string

type UserMiddleware struct {
	AuthService AuthService
	UserStore   users.UserStore
}

const UserContextKey = contextKey("user")

func SetUser(r *http.Request, user *users.User) *http.Request {
	ctx := context.WithValue(r.Context(), UserContextKey, user)
	return r.WithContext(ctx)
}

func GetUser(r *http.Request) *users.User {
	user, ok := r.Context().Value(UserContextKey).(*users.User)

	if !ok {
		panic("missing user in request")
	}

	return user
}

func (um *UserMiddleware) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Authorization")
		authHeader := r.Header.Get("Authorization")
		ctx := r.Context()

		tracer := otel.Tracer(authServiceTracerName)
		ctx, span := tracer.Start(ctx, "IdentifyRequestUser")

		if authHeader == "" {
			r = SetUser(r, AnonymousUser)

			span.End()

			next.ServeHTTP(w, r)
			return
		}

		headerParts := strings.Split(authHeader, " ") // Bearer <TOKEN>
		if len(headerParts) != 2 || headerParts[0] != "Bearer" {
			errMessage := "invalid token format"
			span.RecordError(errors.New(errMessage))
			span.SetStatus(codes.Error, errMessage)
			span.End()

			utils.WriteJSON(w, http.StatusUnauthorized, utils.Envelope{"message": "invalid authorization header"})
			return
		}

		token, ok := um.AuthService.VerifyToken(headerParts[1], JwtAccessTokenSecretKey)

		if !ok {
			errMessage := "invalid token"
			span.RecordError(errors.New(errMessage))
			span.SetStatus(codes.Error, errMessage)
			span.End()

			utils.WriteJSON(w, http.StatusUnauthorized, utils.Envelope{"message": "invalid token"})
			return
		}

		claims, ok := token.Claims.(*jwt.RegisteredClaims)
		if !ok || claims.Subject == "" {
			errMessage := "invalid token payload"
			span.RecordError(errors.New(errMessage))
			span.SetStatus(codes.Error, errMessage)
			span.End()

			utils.WriteJSON(w, http.StatusUnauthorized, utils.Envelope{"message": "invalid token payload"})
			return
		}

		user, err := um.UserStore.GetUserByID(ctx, claims.Subject)
		if err != nil || user == nil {
			if user == nil {
				span.End()
			} else {
				errMessage := "error fetching user by id"
				span.RecordError(errors.New(errMessage))
				span.SetStatus(codes.Error, errMessage)
				span.End()
			}

			utils.WriteJSON(w, http.StatusInternalServerError, utils.Envelope{"message": "internal server error"})
			return
		}

		r = SetUser(r, user)

		span.End()

		next.ServeHTTP(w, r)
	})
}

func (um *UserMiddleware) RequireUser(next http.HandlerFunc) http.HandlerFunc {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := GetUser(r)

		if um.AuthService.IsAnonymousUser(user) {
			utils.WriteJSON(w, http.StatusUnauthorized, utils.Envelope{"message": "you must be logged in to access this route"})
			return
		}

		next.ServeHTTP(w, r)
	})
}
