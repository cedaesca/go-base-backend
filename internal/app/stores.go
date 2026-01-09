package app

import (
	"github.com/bodibly/server/internal/auth"
	"github.com/bodibly/server/internal/users"
)

type StoreProvider interface {
	Users() users.UserStore
	Tokens() auth.RefreshTokenStore
	EmailOtpRequests() auth.EmailOtpRequestStore
}

type Stores struct {
	users       users.UserStore
	tokens      auth.RefreshTokenStore
	otpRequests auth.EmailOtpRequestStore
}

func (s *Stores) Users() users.UserStore                      { return s.users }
func (s *Stores) Tokens() auth.RefreshTokenStore              { return s.tokens }
func (s *Stores) EmailOtpRequests() auth.EmailOtpRequestStore { return s.otpRequests }

func (a *Application) InitStores() {
	a.Stores = &Stores{
		users:       users.NewPostgresUserStore(a.db),
		tokens:      auth.NewPostgresRefreshTokenStore(a.db),
		otpRequests: auth.NewPostgresEmailOtpStore(a.db),
	}
}
