package auth

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bodibly/server/internal/mail"
	"github.com/bodibly/server/internal/users"
	"github.com/golang-jwt/jwt/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	originalAccess := jwtAccessTokenSecret
	originalRefresh := jwtRefreshTokenSecret

	jwtAccessTokenSecret = []byte("test-access-secret")
	jwtRefreshTokenSecret = []byte("test-refresh-secret")

	code := m.Run()

	jwtAccessTokenSecret = originalAccess
	jwtRefreshTokenSecret = originalRefresh

	os.Exit(code)
}

func TestAuthService_Login(t *testing.T) {
	ctx := context.Background()

	t.Run("errors when user store fails", func(t *testing.T) {
		expectedErr := errors.New("boom")
		svc := newAuthServiceForTest(t)
		svc.userStore = &userStoreMock{
			getUserByEmailFn: func(ctx context.Context, email string) (*users.User, error) {
				return nil, expectedErr
			},
		}

		_, _, err := svc.Login(ctx, "user@example.com", "secret")
		require.ErrorIs(t, err, expectedErr)
	})

	t.Run("invalid credentials when user not found", func(t *testing.T) {
		svc := newAuthServiceForTest(t)
		svc.userStore = &userStoreMock{
			getUserByEmailFn: func(ctx context.Context, email string) (*users.User, error) {
				return nil, nil
			},
		}

		_, _, err := svc.Login(ctx, "user@example.com", "secret")
		require.ErrorIs(t, err, ErrInvalidCredentials)
	})

	t.Run("invalid credentials when password mismatch", func(t *testing.T) {
		user := newTestUser(t, "user@example.com", "secret")
		svc := newAuthServiceForTest(t)
		svc.userStore = &userStoreMock{
			getUserByEmailFn: func(ctx context.Context, email string) (*users.User, error) {
				return user, nil
			},
		}

		_, _, err := svc.Login(ctx, "user@example.com", "wrong")
		require.ErrorIs(t, err, ErrInvalidCredentials)
	})

	t.Run("happy path", func(t *testing.T) {
		user := newTestUser(t, "user@example.com", "secret")
		svc := newAuthServiceForTest(t)
		insertCalled := false
		svc.userStore = &userStoreMock{
			getUserByEmailFn: func(ctx context.Context, email string) (*users.User, error) {
				return user, nil
			},
		}
		svc.refreshTokenStore = &refreshTokenStoreMock{
			insertFn: func(ctx context.Context, token *RefreshToken) (uuid.UUID, error) {
				insertCalled = true
				require.Equal(t, user.ID, token.UserID)
				require.NotEmpty(t, token.Hash)
				return uuid.New(), nil
			},
		}

		access, refresh, err := svc.Login(ctx, "user@example.com", "secret")
		require.NoError(t, err)
		require.NotEmpty(t, access)
		require.NotEmpty(t, refresh)
		require.True(t, insertCalled)
	})
}

func TestAuthService_CompleteRegistration(t *testing.T) {
	ctx := context.Background()
	otp := "123456"

	t.Run("propagates store error", func(t *testing.T) {
		expectedErr := errors.New("db down")
		svc := newAuthServiceForTest(t)
		svc.emailOtpRequestStore = &emailOtpRequestStoreMock{
			getPendingFn: func(ctx context.Context, email, hash string, purpose EmailOtpPurpose) (*EmailOtpRequest, error) {
				return nil, expectedErr
			},
		}

		_, err := svc.CompleteRegistration(ctx, otp, "user@example.com", "user", "password", "")
		require.ErrorIs(t, err, expectedErr)
	})

	t.Run("returns invalid otp when not found", func(t *testing.T) {
		svc := newAuthServiceForTest(t)
		svc.emailOtpRequestStore = &emailOtpRequestStoreMock{
			getPendingFn: func(ctx context.Context, email, hash string, purpose EmailOtpPurpose) (*EmailOtpRequest, error) {
				return nil, nil
			},
		}

		_, err := svc.CompleteRegistration(ctx, otp, "user@example.com", "user", "password", "")
		require.ErrorIs(t, err, ErrInvalidOtp)
	})

	t.Run("expires otp when outdated", func(t *testing.T) {
		updated := false
		svc := newAuthServiceForTest(t)
		svc.emailOtpRequestStore = &emailOtpRequestStoreMock{
			getPendingFn: func(ctx context.Context, email, hash string, purpose EmailOtpPurpose) (*EmailOtpRequest, error) {
				return &EmailOtpRequest{
					ID:        uuid.New(),
					Email:     email,
					Status:    EmailOtpStatusPending,
					ExpiresAt: time.Now().Add(-time.Minute),
				}, nil
			},
			updateFn: func(ctx context.Context, eor *EmailOtpRequest) error {
				updated = true
				require.Equal(t, EmailOtpStatusExpired, eor.Status)
				return nil
			},
		}

		_, err := svc.CompleteRegistration(ctx, otp, "user@example.com", "user", "password", "")
		require.ErrorIs(t, err, ErrInvalidOtp)
		require.True(t, updated)
	})

	t.Run("propagates create user error", func(t *testing.T) {
		expectedErr := errors.New("insert failed")
		svc := newAuthServiceForTest(t)
		svc.emailOtpRequestStore = &emailOtpRequestStoreMock{
			getPendingFn: func(ctx context.Context, email, hash string, purpose EmailOtpPurpose) (*EmailOtpRequest, error) {
				return &EmailOtpRequest{
					ID:        uuid.New(),
					Email:     email,
					Status:    EmailOtpStatusPending,
					ExpiresAt: time.Now().Add(time.Minute),
				}, nil
			},
			updateFn: func(ctx context.Context, eor *EmailOtpRequest) error {
				return nil
			},
		}
		svc.userStore = &userStoreMock{
			createUserFn: func(ctx context.Context, user *users.User) error {
				return expectedErr
			},
		}

		_, err := svc.CompleteRegistration(ctx, otp, "user@example.com", "user", "password", "")
		require.ErrorIs(t, err, expectedErr)
	})

	t.Run("success path updates otp and returns user", func(t *testing.T) {
		updated := false
		svc := newAuthServiceForTest(t)
		svc.emailOtpRequestStore = &emailOtpRequestStoreMock{
			getPendingFn: func(ctx context.Context, email, hash string, purpose EmailOtpPurpose) (*EmailOtpRequest, error) {
				return &EmailOtpRequest{
					ID:        uuid.New(),
					Email:     email,
					Status:    EmailOtpStatusPending,
					ExpiresAt: time.Now().Add(time.Minute),
				}, nil
			},
			updateFn: func(ctx context.Context, eor *EmailOtpRequest) error {
				updated = true
				require.Equal(t, EmailOtpStatusUsed, eor.Status)
				return nil
			},
		}
		svc.userStore = &userStoreMock{
			createUserFn: func(ctx context.Context, user *users.User) error {
				user.ID = uuid.New()
				return nil
			},
		}

		user, err := svc.CompleteRegistration(ctx, otp, "user@example.com", "user", "password", "")
		require.NoError(t, err)
		require.Equal(t, "user@example.com", user.Email)
		require.Equal(t, "user", user.Username)
		require.True(t, updated)
	})
}

func TestAuthService_StartRegistration(t *testing.T) {
	ctx := context.Background()

	t.Run("returns immediately when user exists", func(t *testing.T) {
		svc := newAuthServiceForTest(t)
		svc.userStore = &userStoreMock{
			getUserByEmailFn: func(ctx context.Context, email string) (*users.User, error) {
				return &users.User{}, nil
			},
		}

		req, err := svc.StartRegistration(ctx, "user@example.com")
		require.NoError(t, err)
		require.Nil(t, req)
	})

	t.Run("fails when revoking pending requests fails", func(t *testing.T) {
		expectedErr := errors.New("revoke fail")
		svc := newAuthServiceForTest(t)
		svc.userStore = &userStoreMock{
			getUserByEmailFn: func(ctx context.Context, email string) (*users.User, error) {
				return nil, nil
			},
		}
		svc.emailOtpRequestStore = &emailOtpRequestStoreMock{
			revokeFn: func(ctx context.Context, email string, purpose EmailOtpPurpose) error {
				return expectedErr
			},
		}

		_, err := svc.StartRegistration(ctx, "user@example.com")
		require.ErrorIs(t, err, expectedErr)
	})

	t.Run("sends otp and persists request", func(t *testing.T) {
		svc := newAuthServiceForTest(t)
		svc.userStore = &userStoreMock{
			getUserByEmailFn: func(ctx context.Context, email string) (*users.User, error) {
				return nil, nil
			},
		}
		createCalled := false
		var persistedHash string
		svc.emailOtpRequestStore = &emailOtpRequestStoreMock{
			revokeFn: func(ctx context.Context, email string, purpose EmailOtpPurpose) error {
				return nil
			},
			createFn: func(ctx context.Context, eor *EmailOtpRequest) (uuid.UUID, error) {
				createCalled = true
				persistedHash = eor.OtpHash
				require.Equal(t, EmailOtpPurposeRegister, eor.Purpose)
				require.Equal(t, EmailOtpStatusPending, eor.Status)
				require.Equal(t, "user@example.com", eor.Email)
				require.WithinDuration(t, time.Now().Add(10*time.Minute), eor.ExpiresAt, time.Minute)
				return uuid.New(), nil
			},
			updateFn: func(ctx context.Context, eor *EmailOtpRequest) error {
				return nil
			},
		}
		var sentOTP string
		svc.mailClient = &mailClientMock{
			sendFn: func(ctx context.Context, msg *mail.Message) error {
				sentOTP = extractDigits(msg.TextBody)
				require.NotEmpty(t, sentOTP)
				require.Equal(t, "Bodibly - One Time Pass code", msg.Subject)
				return nil
			},
		}

		req, err := svc.StartRegistration(ctx, "user@example.com")
		require.NoError(t, err)
		require.True(t, createCalled)
		require.Equal(t, persistedHash, req.OtpHash)
		require.Equal(t, hashStringHelper(sentOTP), persistedHash)
	})

	t.Run("rolls back otp when mail send fails", func(t *testing.T) {
		expectedErr := errors.New("mailer down")
		svc := newAuthServiceForTest(t)
		svc.userStore = &userStoreMock{
			getUserByEmailFn: func(ctx context.Context, email string) (*users.User, error) {
				return nil, nil
			},
		}
		updateCalled := false
		svc.emailOtpRequestStore = &emailOtpRequestStoreMock{
			revokeFn: func(ctx context.Context, email string, purpose EmailOtpPurpose) error {
				return nil
			},
			createFn: func(ctx context.Context, eor *EmailOtpRequest) (uuid.UUID, error) {
				return uuid.New(), nil
			},
			updateFn: func(ctx context.Context, eor *EmailOtpRequest) error {
				updateCalled = true
				require.Equal(t, EmailOtpStatusRevoked, eor.Status)
				return nil
			},
		}
		svc.mailClient = &mailClientMock{
			sendFn: func(ctx context.Context, msg *mail.Message) error {
				return expectedErr
			},
		}

		req, err := svc.StartRegistration(ctx, "user@example.com")
		require.ErrorIs(t, err, expectedErr)
		require.Nil(t, req)
		require.True(t, updateCalled)
	})
}

func TestAuthService_rotateRefreshToken(t *testing.T) {
	ctx := context.Background()
	newTokenID := uuid.New()
	rawToken := "refresh-token"
	hashed := hashStringHelper(rawToken)

	t.Run("returns error when token missing", func(t *testing.T) {
		svc := newAuthServiceForTest(t)
		svc.refreshTokenStore = &refreshTokenStoreMock{
			getTokenByHashFn: func(ctx context.Context, hash string) (*RefreshToken, error) {
				return nil, nil
			},
		}

		err := svc.rotateRefreshToken(ctx, rawToken, &newTokenID)
		require.ErrorIs(t, err, ErrRefreshTokenNotFound)
	})

	t.Run("detects replay", func(t *testing.T) {
		svc := newAuthServiceForTest(t)
		replaced := uuid.New()
		svc.refreshTokenStore = &refreshTokenStoreMock{
			getTokenByHashFn: func(ctx context.Context, hash string) (*RefreshToken, error) {
				require.Equal(t, hashed, hash)
				return &RefreshToken{ReplacedBy: &replaced}, nil
			},
		}

		err := svc.rotateRefreshToken(ctx, rawToken, &newTokenID)
		require.ErrorIs(t, err, ErrTokenReplay)
	})

	t.Run("replaces token", func(t *testing.T) {
		svc := newAuthServiceForTest(t)
		replaceCalled := false
		svc.refreshTokenStore = &refreshTokenStoreMock{
			getTokenByHashFn: func(ctx context.Context, hash string) (*RefreshToken, error) {
				require.Equal(t, hashed, hash)
				return &RefreshToken{}, nil
			},
			replaceFn: func(ctx context.Context, replacedTokenHash string, replacedById string) error {
				replaceCalled = true
				require.Equal(t, hashed, replacedTokenHash)
				require.Equal(t, newTokenID.String(), replacedById)
				return nil
			},
		}

		err := svc.rotateRefreshToken(ctx, rawToken, &newTokenID)
		require.NoError(t, err)
		require.True(t, replaceCalled)
	})
}

func TestAuthService_RefreshAccessToken(t *testing.T) {
	ctx := context.Background()

	t.Run("invalid token", func(t *testing.T) {
		svc := newAuthServiceForTest(t)
		_, _, err := svc.RefreshAccessToken(ctx, "not-a-jwt")
		require.ErrorIs(t, err, ErrUnexpectedSigningMethod)
	})

	t.Run("replay detected", func(t *testing.T) {
		subject := uuid.New().String()
		token := newSignedRefreshToken(t, subject)
		svc := newAuthServiceForTest(t)
		svc.refreshTokenStore = &refreshTokenStoreMock{
			insertFn: func(ctx context.Context, token *RefreshToken) (uuid.UUID, error) {
				return uuid.New(), nil
			},
			getTokenByHashFn: func(ctx context.Context, hash string) (*RefreshToken, error) {
				replaced := uuid.New()
				return &RefreshToken{ReplacedBy: &replaced}, nil
			},
		}

		_, _, err := svc.RefreshAccessToken(ctx, token)
		require.ErrorIs(t, err, ErrTokenReplay)
	})

	t.Run("success", func(t *testing.T) {
		subject := uuid.New().String()
		token := newSignedRefreshToken(t, subject)
		replaceCalled := false
		svc := newAuthServiceForTest(t)
		hashed := hashStringHelper(token)
		svc.refreshTokenStore = &refreshTokenStoreMock{
			insertFn: func(ctx context.Context, token *RefreshToken) (uuid.UUID, error) {
				return uuid.New(), nil
			},
			getTokenByHashFn: func(ctx context.Context, hash string) (*RefreshToken, error) {
				require.Equal(t, hashed, hash)
				return &RefreshToken{}, nil
			},
			replaceFn: func(ctx context.Context, replacedTokenHash string, replacedById string) error {
				replaceCalled = true
				require.Equal(t, hashed, replacedTokenHash)
				require.NotEmpty(t, replacedById)
				return nil
			},
		}

		access, refresh, err := svc.RefreshAccessToken(ctx, token)
		require.NoError(t, err)
		require.NotEmpty(t, access)
		require.NotEmpty(t, refresh)
		require.True(t, replaceCalled)
	})
}

// --- helpers & mocks ---

func newAuthServiceForTest(t *testing.T) *authService {
	t.Helper()

	return &authService{
		logger:               log.New(io.Discard, "test", 0),
		mailClient:           &mailClientMock{},
		refreshTokenStore:    &refreshTokenStoreMock{},
		userStore:            &userStoreMock{},
		emailOtpRequestStore: &emailOtpRequestStoreMock{},
	}
}

func newTestUser(t *testing.T, email string, password string) *users.User {
	t.Helper()

	user := &users.User{
		ID:       uuid.New(),
		Email:    email,
		Username: "user",
	}

	require.NoError(t, user.PasswordHash.Set(password))

	return user
}

func newSignedRefreshToken(t *testing.T, subject string) string {
	t.Helper()

	claims := jwt.RegisteredClaims{
		Subject:   subject,
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(jwtRefreshTokenSecret)
	require.NoError(t, err)

	return signed
}

func hashStringHelper(value string) string {
	svc := &authService{}
	return svc.hashString(value)
}

func extractDigits(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

type userStoreMock struct {
	createUserFn        func(context.Context, *users.User) error
	getUserByUsernameFn func(context.Context, string) (*users.User, error)
	getUserByEmailFn    func(context.Context, string) (*users.User, error)
	updateUserFn        func(context.Context, *users.User) error
	getUserByIDFn       func(context.Context, string) (*users.User, error)
}

func (m *userStoreMock) CreateUser(ctx context.Context, user *users.User) error {
	if m.createUserFn == nil {
		panic("CreateUser called unexpectedly")
	}
	return m.createUserFn(ctx, user)
}

func (m *userStoreMock) GetUserByUsername(ctx context.Context, username string) (*users.User, error) {
	if m.getUserByUsernameFn == nil {
		panic("GetUserByUsername called unexpectedly")
	}
	return m.getUserByUsernameFn(ctx, username)
}

func (m *userStoreMock) GetUserByEmail(ctx context.Context, email string) (*users.User, error) {
	if m.getUserByEmailFn == nil {
		panic("GetUserByEmail called unexpectedly")
	}
	return m.getUserByEmailFn(ctx, email)
}

func (m *userStoreMock) UpdateUser(ctx context.Context, user *users.User) error {
	if m.updateUserFn == nil {
		panic("UpdateUser called unexpectedly")
	}
	return m.updateUserFn(ctx, user)
}

func (m *userStoreMock) GetUserByID(ctx context.Context, id string) (*users.User, error) {
	if m.getUserByIDFn == nil {
		panic("GetUserByID called unexpectedly")
	}
	return m.getUserByIDFn(ctx, id)
}

type refreshTokenStoreMock struct {
	insertFn         func(context.Context, *RefreshToken) (uuid.UUID, error)
	getTokenByHashFn func(context.Context, string) (*RefreshToken, error)
	replaceFn        func(context.Context, string, string) error
}

func (m *refreshTokenStoreMock) Insert(ctx context.Context, token *RefreshToken) (uuid.UUID, error) {
	if m.insertFn == nil {
		panic("Insert called unexpectedly")
	}
	return m.insertFn(ctx, token)
}

func (m *refreshTokenStoreMock) GetTokenByHash(ctx context.Context, hash string) (*RefreshToken, error) {
	if m.getTokenByHashFn == nil {
		panic("GetTokenByHash called unexpectedly")
	}
	return m.getTokenByHashFn(ctx, hash)
}

func (m *refreshTokenStoreMock) Replace(ctx context.Context, replacedTokenHash string, replacedById string) error {
	if m.replaceFn == nil {
		panic("Replace called unexpectedly")
	}
	return m.replaceFn(ctx, replacedTokenHash, replacedById)
}

type emailOtpRequestStoreMock struct {
	createFn     func(context.Context, *EmailOtpRequest) (uuid.UUID, error)
	getByHashFn  func(context.Context, string) (*EmailOtpRequest, error)
	getPendingFn func(context.Context, string, string, EmailOtpPurpose) (*EmailOtpRequest, error)
	updateFn     func(context.Context, *EmailOtpRequest) error
	revokeFn     func(context.Context, string, EmailOtpPurpose) error
}

func (m *emailOtpRequestStoreMock) CreateEmailOtpRequest(ctx context.Context, eor *EmailOtpRequest) (uuid.UUID, error) {
	if m.createFn == nil {
		panic("CreateEmailOtpRequest called unexpectedly")
	}
	return m.createFn(ctx, eor)
}

func (m *emailOtpRequestStoreMock) GetEmailOtpRequestByHash(ctx context.Context, hash string) (*EmailOtpRequest, error) {
	if m.getByHashFn == nil {
		panic("GetEmailOtpRequestByHash called unexpectedly")
	}
	return m.getByHashFn(ctx, hash)
}

func (m *emailOtpRequestStoreMock) GetPendingEmailOtpRequest(ctx context.Context, email string, hash string, purpose EmailOtpPurpose) (*EmailOtpRequest, error) {
	if m.getPendingFn == nil {
		panic("GetPendingEmailOtpRequest called unexpectedly")
	}
	return m.getPendingFn(ctx, email, hash, purpose)
}

func (m *emailOtpRequestStoreMock) UpdateEmailOtpRequest(ctx context.Context, eor *EmailOtpRequest) error {
	if m.updateFn == nil {
		panic("UpdateEmailOtpRequest called unexpectedly")
	}
	return m.updateFn(ctx, eor)
}

func (m *emailOtpRequestStoreMock) RevokeAllPendingEmailOtpRequests(ctx context.Context, email string, purpose EmailOtpPurpose) error {
	if m.revokeFn == nil {
		panic("RevokeAllPendingEmailOtpRequests called unexpectedly")
	}
	return m.revokeFn(ctx, email, purpose)
}

type mailClientMock struct {
	sendFn     func(context.Context, *mail.Message) error
	sendBulkFn func(context.Context, []*mail.Message) error
	healthFn   func(context.Context) error
	closeFn    func() error
}

func (m *mailClientMock) Send(ctx context.Context, msg *mail.Message) error {
	if m.sendFn == nil {
		return nil
	}
	return m.sendFn(ctx, msg)
}

func (m *mailClientMock) SendBulk(ctx context.Context, msgs []*mail.Message) error {
	if m.sendBulkFn == nil {
		return nil
	}
	return m.sendBulkFn(ctx, msgs)
}

func (m *mailClientMock) HealthCheck(ctx context.Context) error {
	if m.healthFn == nil {
		return nil
	}
	return m.healthFn(ctx)
}

func (m *mailClientMock) Close() error {
	if m.closeFn == nil {
		return nil
	}
	return m.closeFn()
}
