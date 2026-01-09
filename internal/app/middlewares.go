package app

import "github.com/bodibly/server/internal/auth"

type Middlewares struct {
	User auth.UserMiddleware
}

func (a *Application) InitMiddlewares() {
	userMiddleware := auth.UserMiddleware{
		AuthService: a.Services.Auth,
		UserStore:   a.Stores.Users(),
	}

	a.Middlewares = Middlewares{
		User: userMiddleware,
	}
}
