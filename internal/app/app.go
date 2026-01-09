package app

import (
	"database/sql"
	"log"
	"os"

	"github.com/bodibly/server/internal/mail"
)

type Application struct {
	Logger      *log.Logger
	db          *sql.DB
	Stores      StoreProvider
	Services    Services
	Handlers    Handlers
	Middlewares Middlewares
	MailClient  mail.MailClient
}

func NewApplication(db *sql.DB) (*Application, error) {
	logger := log.New(os.Stdout, "", log.Ldate|log.Ltime)

	app := &Application{
		Logger: logger,
		db:     db,
	}

	mailClient, err := app.initMailClient()

	if err != nil {
		app.Logger.Printf("ERROR: Error occured during mail client init: %v", err)

		panic(err)
	}

	app.MailClient = mailClient

	app.InitStores()
	app.InitServices()
	app.InitMiddlewares()
	app.InitHandlers()

	return app, nil
}

func (app *Application) initMailClient() (mail.MailClient, error) {
	client, err := mail.NewClientFromEnv()

	if err != nil {
		return nil, err
	}

	return client, err
}
