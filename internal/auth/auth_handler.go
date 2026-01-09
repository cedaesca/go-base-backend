package auth

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/bodibly/server/internal/users"
	"github.com/bodibly/server/internal/utils"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/httprate"
	"github.com/go-playground/validator"
	"go.opentelemetry.io/otel/trace"
)

type AuthHandler struct {
	logger      *log.Logger
	authService AuthService
	validate    *validator.Validate
	limitersOn  bool
}

type loginRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required"`
}

type startUserRegistrationRequest struct {
	Email string `json:"email" validate:"required,email"`
}

type completeUserRegistrationRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Username string `json:"username" validate:"required,min=3,max=50"`
	Password string `json:"password" validate:"required,min=8,max=255"`
	Bio      string `json:"bio"`
	Otp      string `json:"otp" validate:"required"`
}

type refreshAccessTokenRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

func NewAuthHandler(l *log.Logger, as AuthService) *AuthHandler {
	validate := utils.NewValidator()

	return &AuthHandler{
		logger:      l,
		authService: as,
		validate:    validate,
		limitersOn:  !utils.EnvIsTruthy(utils.DisableRateLimitingEnvVar),
	}
}

func (h *AuthHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	ctx := r.Context()

	span := trace.SpanFromContext(ctx)
	span.SetName("POST /auth/login")

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.logger.Printf("ERROR: HandleLoginRequest: %v", err)
		utils.WriteJSON(w, http.StatusBadRequest, utils.Envelope{"message": "invalid request payload"})

		return
	}

	if err := h.validate.Struct(req); err != nil {
		utils.HandleValidationErrorHttpResponse(w, err)
		return
	}

	accessToken, refreshToken, err := h.authService.Login(ctx, req.Email, req.Password)

	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			utils.WriteJSON(w, http.StatusUnauthorized, utils.Envelope{"message": "invalid credentials"})

			return
		}

		utils.WriteJSON(w, http.StatusInternalServerError, utils.Envelope{"message": "internal server error"})
		return
	}

	utils.HandleDataResponse(w, http.StatusOK, utils.ResponseData{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"token_type":    "Bearer",
		"expires_in":    AccessTokenTtl.Seconds(),
	})
}

func (h *AuthHandler) HandleCompleteRegister(w http.ResponseWriter, r *http.Request) {
	var req completeUserRegistrationRequest
	ctx := r.Context()

	span := trace.SpanFromContext(ctx)
	span.SetName("POST /auth/register/complete")

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.logger.Printf("ERROR: decoding register request: %v", err)

		utils.WriteJSON(w, http.StatusBadRequest, utils.Envelope{"message": "invalid request payload"})

		return
	}

	if err := h.validate.Struct(req); err != nil {
		utils.HandleValidationErrorHttpResponse(w, err)
		return
	}

	user, err := h.authService.CompleteRegistration(ctx, req.Otp, req.Email, req.Username, req.Password, req.Bio)
	if err != nil {
		if err == ErrInvalidOtp {
			utils.WriteJSON(w, http.StatusUnauthorized, utils.Envelope{"message": "invalid otp"})

			return
		}

		if err == users.ErrDuplicateUsername {
			utils.WriteJSON(w, http.StatusConflict, utils.Envelope{"message": "the username is already taken"})

			return
		}

		utils.WriteJSON(w, http.StatusInternalServerError, utils.Envelope{"message": "internal server error"})
		return
	}

	utils.WriteJSON(w, http.StatusCreated, utils.Envelope{"data": utils.ResponseData{
		"user": user,
	}})
}

func (h *AuthHandler) HandleStartRegistration(w http.ResponseWriter, r *http.Request) {
	var req startUserRegistrationRequest
	ctx := r.Context()

	span := trace.SpanFromContext(ctx)
	span.SetName("POST /auth/register/start")

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.logger.Printf("ERROR: decoding register request: %v", err)

		utils.WriteJSON(w, http.StatusBadRequest, utils.Envelope{"message": "invalid request payload"})

		return
	}

	if err := h.validate.Struct(req); err != nil {
		utils.HandleValidationErrorHttpResponse(w, err)
		return
	}

	go func(email string, parentSpanCtx trace.SpanContext) {
		baseCtx := context.Background()
		if parentSpanCtx.IsValid() {
			baseCtx = trace.ContextWithSpanContext(baseCtx, parentSpanCtx)
		}

		taskCtx, cancel := context.WithTimeout(baseCtx, 30*time.Second)
		defer cancel()

		if _, err := h.authService.StartRegistration(taskCtx, email); err != nil {
			h.logger.Printf("ERROR: StartRegistration: %v", err)
		}
	}(req.Email, span.SpanContext())

	utils.WriteJSON(w, http.StatusAccepted, utils.Envelope{})
}

func (h *AuthHandler) HandleRefreshAccessToken(w http.ResponseWriter, r *http.Request) {
	var req refreshAccessTokenRequest
	ctx := r.Context()

	span := trace.SpanFromContext(ctx)
	span.SetName("POST /auth/refresh")

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.logger.Printf("ERROR: decoding register request: %v", err)

		utils.WriteJSON(w, http.StatusBadRequest, utils.Envelope{"message": "invalid request payload"})

		return
	}

	if err := h.validate.Struct(req); err != nil {
		utils.HandleValidationErrorHttpResponse(w, err)
		return
	}

	accessToken, refreshToken, err := h.authService.RefreshAccessToken(ctx, req.RefreshToken)
	if err != nil {
		utils.WriteJSON(w, http.StatusUnauthorized, utils.Envelope{"message": "invalid refresh token"})
		return
	}

	utils.HandleDataResponse(w, http.StatusOK, utils.ResponseData{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"token_type":    "Bearer",
		"expires_in":    AccessTokenTtl.Seconds(),
	})
}

func (h *AuthHandler) RegisterRoutes(r *chi.Mux) {
	r.Route("/auth", func(r chi.Router) {
		var (
			loginLimiters    []func(http.Handler) http.Handler
			refreshLimiters  []func(http.Handler) http.Handler
			registerLimiters []func(http.Handler) http.Handler
			completeLimiters []func(http.Handler) http.Handler
		)

		if h.limitersOn {
			r.Use(httprate.LimitByIP(60, 20*time.Minute))

			strictWindowLimiter := httprate.LimitByIP(5, 5*time.Minute)
			strictBurstLimiter := httprate.LimitByIP(3, time.Minute)
			relaxedWindowLimiter := httprate.LimitByIP(15, 5*time.Minute)
			relaxedBurstLimiter := httprate.LimitByIP(5, time.Minute)

			stricterBurstLimiter := httprate.LimitByIP(1, time.Second)

			loginLimiters = append(loginLimiters, strictWindowLimiter, strictBurstLimiter, stricterBurstLimiter)
			refreshLimiters = append(refreshLimiters, strictWindowLimiter, strictBurstLimiter, stricterBurstLimiter)
			registerLimiters = append(registerLimiters, strictWindowLimiter, strictBurstLimiter)
			completeLimiters = append(completeLimiters, relaxedWindowLimiter, relaxedBurstLimiter)
		}

		r.With(loginLimiters...).Post("/login", h.HandleLogin)
		r.With(refreshLimiters...).Post("/refresh", h.HandleRefreshAccessToken)
		r.With(registerLimiters...).Post("/register/start", h.HandleStartRegistration)
		r.With(completeLimiters...).Post("/register/complete", h.HandleCompleteRegister)
	})
}
