package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"time"

	"github.com/bodibly/server/internal/mail"
	"github.com/bodibly/server/internal/users"
	"github.com/golang-jwt/jwt/v4"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"golang.org/x/crypto/bcrypt"
)

const authServiceTracerName = "AuthService"

const (
	ScopeAuth = "authentication"
)

var (
	ErrInvalidCredentials      = errors.New("invalid credentials")
	ErrInvalidRefreshToken     = errors.New("invalid refresh token")
	ErrNotConfiguredSecret     = errors.New("secret not configured")
	ErrUnexpectedSigningMethod = errors.New("unexpected signing method")
	ErrInvalidTokenPayload     = errors.New("invalid token payload")
	ErrTokenReplay             = errors.New("attempted to use replaced refresh token")
	ErrRefreshTokenNotFound    = errors.New("refresh token not found")
	ErrInvalidOtp              = errors.New("invalid otp")
)

var (
	AccessTokenTtl           = 5 * time.Minute
	RefreshTokenTtl          = 24 * time.Hour
	JwtAccessTokenSecretKey  = "JWT_ACCESS_TOKEN_SECRET"
	JwtRefreshTokenSecretKey = "JWT_REFRESH_TOKEN_SECRET"
	jwtAccessTokenSecret     = []byte(os.Getenv("JWT_ACCESS_TOKEN_SECRET"))
	jwtRefreshTokenSecret    = []byte(os.Getenv("JWT_REFRESH_TOKEN_SECRET"))
	dummyPasswordHash        = mustGenerateDummyPasswordHash()
)

var AnonymousUser = &users.User{} // EVERYONE WHOS NOT LOGGED IN

type AuthService interface {
	Login(ctx context.Context, email string, password string) (string, string, error)
	CompleteRegistration(ctx context.Context, otp string, email string, username string, password string, bio string) (*users.User, error)
	RefreshAccessToken(ctx context.Context, oldRefreshToken string) (string, string, error)
	VerifyToken(raw string, secretKey string) (*jwt.Token, bool)
	IsAnonymousUser(user *users.User) bool
	StartRegistration(ctx context.Context, email string) (*EmailOtpRequest, error)
}

type authService struct {
	logger               *log.Logger
	mailClient           mail.MailClient
	refreshTokenStore    RefreshTokenStore
	userStore            users.UserStore
	emailOtpRequestStore EmailOtpRequestStore
}

func NewAuthService(logger *log.Logger, mc mail.MailClient, rts RefreshTokenStore, us users.UserStore, eors EmailOtpRequestStore) AuthService {
	return &authService{
		logger:               logger,
		mailClient:           mc,
		refreshTokenStore:    rts,
		userStore:            us,
		emailOtpRequestStore: eors,
	}
}

func (s *authService) IsAnonymousUser(user *users.User) bool {
	return user == AnonymousUser
}

func (s *authService) Login(ctx context.Context, email string, password string) (string, string, error) {
	tracer := otel.Tracer(authServiceTracerName)

	ctx, span := tracer.Start(ctx, "AuthenticateUser")
	defer span.End()

	user, err := s.userStore.GetUserByEmail(ctx, email)
	if err != nil {
		s.logger.Printf("ERROR: GetUserByEmail: %v", err)

		return "", "", err
	}

	if user == nil {
		s.simulatePasswordCheckDelay(password)
		return "", "", ErrInvalidCredentials
	}

	ctx, comparePasswordSpan := tracer.Start(ctx, "ComparePassword")

	passwordsDoMatch, err := user.PasswordHash.Matches(password)
	if err != nil {
		comparePasswordSpan.RecordError(err)
		comparePasswordSpan.SetStatus(codes.Error, "pass comparison failure")
		comparePasswordSpan.End()

		s.logger.Printf("ERORR: PasswordHash.Mathes %v", err)

		return "", "", err
	}

	comparePasswordSpan.End()

	if !passwordsDoMatch {
		return "", "", ErrInvalidCredentials
	}

	uidStr := user.ID.String()

	ctx, generateTokensSpan := tracer.Start(ctx, "GenerateTokens")

	pAccessToken, pRefreshToken, _, err := s.generateAccessAndRefreshTokens(ctx, uidStr)
	if err != nil {
		generateTokensSpan.RecordError(err)
		generateTokensSpan.SetStatus(codes.Error, "tokens generation failure")
		generateTokensSpan.End()

		return "", "", err
	}

	generateTokensSpan.End()

	return pAccessToken, pRefreshToken, nil
}

func (s *authService) CompleteRegistration(ctx context.Context, otp string, email string, username string, password string, bio string) (*users.User, error) {
	tracer := otel.Tracer(authServiceTracerName)
	ctx, span := tracer.Start(ctx, "CompleteRegistration")
	span.SetAttributes(
		attribute.String("auth.email", email),
		attribute.String("auth.username", username),
		attribute.String("auth.registration.purpose", string(EmailOtpPurposeRegister)),
	)
	defer span.End()

	hashedOtp := s.hashString(otp)
	eor, err := s.emailOtpRequestStore.GetPendingEmailOtpRequest(ctx, email, hashedOtp, EmailOtpPurposeRegister)

	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "fetch pending otp request failure")

		return nil, err
	}

	if eor == nil {
		span.SetStatus(codes.Error, "invalid otp")
		span.SetAttributes(attribute.String("auth.registration.result", "otp_not_found"))

		return nil, ErrInvalidOtp
	}

	s.logger.Printf("OTP found - %v", eor)

	if time.Now().UTC().After(eor.ExpiresAt) {
		eor.Status = EmailOtpStatusExpired
		s.emailOtpRequestStore.UpdateEmailOtpRequest(ctx, eor)

		s.logger.Printf("ERROR: otp expired - id: %s", eor.ID)
		span.SetStatus(codes.Error, "invalid otp")
		span.SetAttributes(attribute.String("auth.registration.result", "otp_expired"))

		return nil, ErrInvalidOtp
	}

	user := &users.User{
		Email:    email,
		Username: username,
	}

	err = user.PasswordHash.Set(password)

	if err != nil {
		s.logger.Printf("ERROR: hashing password %v", err)
		span.RecordError(err)
		span.SetStatus(codes.Error, "hash password failure")

		return nil, err
	}

	err = s.userStore.CreateUser(ctx, user)

	if err != nil {
		s.logger.Printf("ERROR: registering user %v", err)
		span.RecordError(err)
		span.SetStatus(codes.Error, "create user failure")

		return nil, err
	}

	eor.Status = EmailOtpStatusUsed
	if err = s.emailOtpRequestStore.UpdateEmailOtpRequest(ctx, eor); err != nil {
		s.logger.Printf("ERROR: otp status update failed %v", err)
		span.RecordError(err)
		span.SetStatus(codes.Error, "update otp status failure")
	}

	span.SetAttributes(attribute.String("auth.registration.result", "completed"))

	return user, nil
}

func (s *authService) StartRegistration(ctx context.Context, email string) (*EmailOtpRequest, error) {
	const otpLen = 8

	tracer := otel.Tracer(authServiceTracerName)
	ctx, span := tracer.Start(ctx, "StartRegistration")
	defer span.End()

	user, err := s.userStore.GetUserByEmail(ctx, email)

	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "get user by email failure")

		return nil, err
	}

	if user != nil {
		return nil, nil
	}

	if err := s.emailOtpRequestStore.RevokeAllPendingEmailOtpRequests(ctx, email, EmailOtpPurposeRegister); err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "revoke pending otp requests failure")

		return nil, err
	}

	otp, err := s.generateNumericOTP(otpLen)

	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "generate otp failure")

		return nil, err
	}

	otpHash := s.hashString(otp)
	otpExpiration := time.Now().Add(10 * time.Minute).UTC()

	eotr := &EmailOtpRequest{
		Email:     email,
		OtpHash:   otpHash,
		Purpose:   EmailOtpPurposeRegister,
		Status:    EmailOtpStatusPending,
		ExpiresAt: otpExpiration,
	}

	if _, err = s.emailOtpRequestStore.CreateEmailOtpRequest(ctx, eotr); err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "create email otp request failure")

		return nil, err
	}

	ctx, sendOtpSpan := tracer.Start(ctx, "SendRegistrationOtpEmail")
	err = s.mailClient.Send(ctx, &mail.Message{
		From: mail.Address{
			Name:  mail.AppFromEmailName,
			Email: mail.AppFromEmail,
		},
		To: []mail.Address{
			{
				Name:  "",
				Email: email,
			},
		},
		Subject:  "Bodibly - One Time Pass code",
		TextBody: fmt.Sprintf("Su código de un solo uso para continuar con el registro: %s", otp),
	})

	sendOtpSpan.End()

	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "send otp email failure")

		eotr.Status = EmailOtpStatusRevoked
		eotr.ExpiresAt = time.Now().UTC()

		if updateErr := s.emailOtpRequestStore.UpdateEmailOtpRequest(ctx, eotr); updateErr != nil {
			s.logger.Printf("ERROR: rollback OTP status after mail failure: %v", updateErr)
		}

		return nil, err
	}

	return eotr, nil
}

func (s *authService) VerifyToken(raw string, secretKey string) (*jwt.Token, bool) {
	var signSecret []byte

	if secretKey == JwtAccessTokenSecretKey {
		signSecret = jwtAccessTokenSecret
	} else {
		signSecret = jwtRefreshTokenSecret
	}

	if len(signSecret) == 0 {
		return nil, false
	}

	parsedToken, err := jwt.ParseWithClaims(raw, &jwt.RegisteredClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, ErrUnexpectedSigningMethod
		}

		return signSecret, nil
	})
	if err != nil || !parsedToken.Valid {
		return nil, false
	}

	return parsedToken, true
}

func (s *authService) RefreshAccessToken(ctx context.Context, raw string) (string, string, error) {
	token, ok := s.VerifyToken(raw, JwtRefreshTokenSecretKey)

	if !ok {
		return "", "", ErrUnexpectedSigningMethod
	}

	subject, err := s.GetSubjectFromToken(token)
	if err != nil {
		return "", "", ErrInvalidTokenPayload
	}

	pAccessToken, pRefreshToken, rTokenId, err := s.generateAccessAndRefreshTokens(ctx, subject)
	if err != nil {
		return "", "", nil
	}

	if err = s.rotateRefreshToken(ctx, raw, rTokenId); err != nil {
		return "", "", err
	}

	return pAccessToken, pRefreshToken, nil
}

func (s *authService) GetSubjectFromToken(token *jwt.Token) (string, error) {
	claims, ok := token.Claims.(*jwt.RegisteredClaims)

	if !ok || claims.Subject == "" {
		return "", ErrInvalidTokenPayload
	}

	return claims.Subject, nil
}

func (s *authService) generateAccessAndRefreshTokens(ctx context.Context, userId string) (string, string, *uuid.UUID, error) {
	pAccessToken, err := s.generateJWT(userId, AccessTokenTtl, jwtAccessTokenSecret)
	if err != nil {
		s.logger.Printf("ERROR: Creating Access Token %v", err)

		return "", "", nil, err
	}

	pRefreshToken, err := s.generateJWT(userId, RefreshTokenTtl, jwtRefreshTokenSecret)
	if err != nil {
		s.logger.Printf("ERROR: Creating Refresh Token %v", err)

		return "", "", nil, err
	}

	parsedUuid, err := uuid.Parse(userId)

	if err != nil {
		s.logger.Printf("ERROR: Parsing user ID %v", err)

		return "", "", nil, err
	}

	rToken := &RefreshToken{
		UserID:    parsedUuid,
		Hash:      s.hashString(pRefreshToken),
		ExpiresAt: time.Now().Add(RefreshTokenTtl).UTC(),
	}

	rTokenId, err := s.refreshTokenStore.Insert(ctx, rToken)

	if err != nil {
		s.logger.Printf("ERROR: inserting refresh token into db %v", err)
		return "", "", nil, err
	}

	return pAccessToken, pRefreshToken, &rTokenId, nil
}

func (s *authService) generateJWT(subject string, ttl time.Duration, signSecret []byte) (string, error) {
	if len(signSecret) == 0 {
		return "", ErrNotConfiguredSecret
	}

	claims := jwt.RegisteredClaims{
		Subject:   subject,
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(ttl).UTC()),
		Issuer:    "http://localhost:8080",
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	tokenString, err := token.SignedString(signSecret)
	if err != nil {
		return "", err
	}

	return tokenString, nil
}

func (s *authService) rotateRefreshToken(ctx context.Context, oldTokenRaw string, newTokenId *uuid.UUID) error {
	hashedOldRt := s.hashString(oldTokenRaw)

	storedRt, err := s.refreshTokenStore.GetTokenByHash(ctx, hashedOldRt)
	if err != nil {
		s.logger.Printf("ERROR: getting existing token by hash %v", err)

		return err
	}

	if storedRt == nil {
		s.logger.Println("WARNING: refresh token not found, aborting rotation")

		return ErrRefreshTokenNotFound
	}

	if storedRt.ReplacedBy != nil {
		s.logger.Println("WARNING: refresh token replay attempt")

		return ErrTokenReplay
	}

	err = s.refreshTokenStore.Replace(ctx, hashedOldRt, newTokenId.String())
	if err != nil {
		if err == sql.ErrNoRows {
			return nil
		}

		s.logger.Printf("ERROR: rotating refresh token %v", err)
		return err
	}

	return nil
}

func (s *authService) hashString(plainToken string) string {
	h := sha256.New()
	h.Write([]byte(plainToken))

	return hex.EncodeToString(h.Sum(nil))
}

func (s *authService) generateNumericOTP(n int) (string, error) {
	const digits = "0123456789"
	out := make([]byte, n)
	max := big.NewInt(int64(len(digits)))

	for i := 0; i < n; i++ {
		r, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = digits[r.Int64()]
	}

	return string(out), nil
}

func mustGenerateDummyPasswordHash() []byte {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("auth: unable to seed dummy password: %v", err))
	}

	hash, err := bcrypt.GenerateFromPassword(buf, 12)
	if err != nil {
		panic(fmt.Sprintf("auth: unable to hash dummy password: %v", err))
	}

	return hash
}

func (s *authService) simulatePasswordCheckDelay(password string) {
	if err := bcrypt.CompareHashAndPassword(dummyPasswordHash, []byte(password)); err != nil && !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		s.logger.Printf("ERROR: dummy password comparison failed: %v", err)
	}
}
