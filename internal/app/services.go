package app

import "github.com/bodibly/server/internal/auth"

type Services struct {
	Auth auth.AuthService
}

func (a *Application) InitServices() {
	authService := auth.NewAuthService(
		a.Logger, a.MailClient,
		a.Stores.Tokens(),
		a.Stores.Users(),
		a.Stores.EmailOtpRequests(),
	)

	a.Services = Services{
		Auth: authService,
	}
}
