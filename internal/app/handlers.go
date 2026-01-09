package app

import "github.com/bodibly/server/internal/auth"

type Handlers struct {
	Auth *auth.AuthHandler
}

func (a *Application) InitHandlers() {
	authHandler := auth.NewAuthHandler(a.Logger, a.Services.Auth)

	a.Handlers = Handlers{
		Auth: authHandler,
	}
}
