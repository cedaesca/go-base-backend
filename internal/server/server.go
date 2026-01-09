package server

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	_ "github.com/joho/godotenv/autoload"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/bodibly/server/internal/app"
	"github.com/bodibly/server/internal/database"
)

type Server struct {
	port int
	db   database.Service
	app  *app.Application
}

func NewServer() *http.Server {
	port, _ := strconv.Atoi(os.Getenv("PORT"))

	db := database.New()

	app, err := app.NewApplication(db.GetDbInstance())
	if err != nil {
		panic(err)
	}

	NewServer := &Server{
		port: port,
		db:   db,
		app:  app,
	}

	// Declare Server config
	server := &http.Server{
		Addr:         fmt.Sprintf(":%d", NewServer.port),
		Handler:      otelhttp.NewHandler(NewServer.RegisterRoutes(), "bodibly"),
		IdleTimeout:  time.Minute,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	return server
}
