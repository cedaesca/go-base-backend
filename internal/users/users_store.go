package users

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/bodibly/server/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	"golang.org/x/crypto/bcrypt"
)

const userStoreTracerName = "UserStore"
const userStoreTable = "users"

var (
	ErrDuplicateUsername = errors.New("username already exists")
	ErrDuplicateEmail    = errors.New("email already exists")
)

type password struct {
	plaintText *string
	hash       []byte
}

func (p *password) Set(plaintextPassword string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(plaintextPassword), 12)
	if err != nil {
		return err
	}

	p.plaintText = &plaintextPassword
	p.hash = hash
	return nil
}

func (p *password) Matches(plaintextPassword string) (bool, error) {
	err := bcrypt.CompareHashAndPassword(p.hash, []byte(plaintextPassword))
	if err != nil {
		switch {
		case errors.Is(err, bcrypt.ErrMismatchedHashAndPassword):
			return false, nil
		default:
			return false, err //internal server error
		}
	}

	return true, nil
}

type User struct {
	ID           uuid.UUID `json:"id"`
	Username     string    `json:"username"`
	Email        string    `json:"email"`
	PasswordHash password  `json:"-"`
	Bio          string    `json:"bio"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type UserStore interface {
	CreateUser(ctx context.Context, user *User) error
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	GetUserByEmail(ctx context.Context, email string) (*User, error)
	UpdateUser(ctx context.Context, user *User) error
	GetUserByID(ctx context.Context, id string) (*User, error)
}

type PostgresUserStore struct {
	db *sql.DB
}

func NewPostgresUserStore(db *sql.DB) *PostgresUserStore {
	return &PostgresUserStore{
		db: db,
	}
}

func (s *PostgresUserStore) CreateUser(ctx context.Context, user *User) error {
	query := `
		INSERT INTO users (id, username, email, password_hash, bio)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, created_at, updated_at
  	`

	tracer := otel.Tracer(userStoreTracerName)
	ctx, span := tracer.Start(ctx, "CreateUser")
	defer span.End()
	database.TagOtelTrace(span, userStoreTable, "INSERT", query)

	newUUID := uuid.New().String()

	err := s.db.QueryRowContext(ctx, query, newUUID, user.Username, user.Email, user.PasswordHash.hash, user.Bio).Scan(&user.ID, &user.CreatedAt, &user.UpdatedAt)
	if err != nil {
		statusMessage := "insert user failure"
		returnedErr := err

		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			switch pgErr.ConstraintName {
			case "users_username_key":
				statusMessage = "duplicate username"
				returnedErr = ErrDuplicateUsername
			case "users_email_key":
				statusMessage = "duplicate email"
				returnedErr = ErrDuplicateEmail
			}
		}

		span.RecordError(err)
		span.SetStatus(codes.Error, statusMessage)

		return returnedErr
	}

	return nil
}

func (s *PostgresUserStore) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	user := &User{
		PasswordHash: password{},
	}

	query := `
		SELECT id, username, email, password_hash, bio, created_at, updated_at
		FROM users
		WHERE email = $1
  	`

	tracer := otel.Tracer(userStoreTracerName)
	ctx, span := tracer.Start(ctx, "GetUserByEmail")
	defer span.End()
	database.TagOtelTrace(span, userStoreTable, "SELECT", query)

	err := s.db.QueryRowContext(ctx, query, email).Scan(
		&user.ID,
		&user.Username,
		&user.Email,
		&user.PasswordHash.hash,
		&user.Bio,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}

	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "select user failure")

		return nil, err
	}

	return user, nil
}

func (s *PostgresUserStore) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	user := &User{
		PasswordHash: password{},
	}

	query := `
		SELECT id, username, email, password_hash, bio, created_at, updated_at
		FROM users
		WHERE username = $1
  	`

	tracer := otel.Tracer(userStoreTracerName)
	ctx, span := tracer.Start(ctx, "GetUserByUsername")
	defer span.End()
	database.TagOtelTrace(span, userStoreTable, "SELECT", query)

	err := s.db.QueryRowContext(ctx, query, username).Scan(
		&user.ID,
		&user.Username,
		&user.Email,
		&user.PasswordHash.hash,
		&user.Bio,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}

	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "select user failure")

		return nil, err
	}

	return user, nil
}

func (s *PostgresUserStore) GetUserByID(ctx context.Context, id string) (*User, error) {
	user := &User{
		PasswordHash: password{},
	}

	query := `
		SELECT id, username, email, password_hash, bio, created_at, updated_at
		FROM users
		WHERE id = $1
  	`

	tracer := otel.Tracer(userStoreTracerName)
	ctx, span := tracer.Start(ctx, "GetUserByID")
	defer span.End()
	database.TagOtelTrace(span, userStoreTable, "SELECT", query)

	err := s.db.QueryRowContext(ctx, query, id).Scan(
		&user.ID,
		&user.Username,
		&user.Email,
		&user.PasswordHash.hash,
		&user.Bio,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}

	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "select user failure")

		return nil, err
	}

	return user, nil
}

func (s *PostgresUserStore) UpdateUser(ctx context.Context, user *User) error {
	query := `
		UPDATE users
		SET username = $1, email = $2, bio = $3, updated_at = CURRENT_TIMESTAMP
		WHERE id = $4
		RETURNING updated_at
  	`

	tracer := otel.Tracer(userStoreTracerName)
	ctx, span := tracer.Start(ctx, "UpdateUser")
	defer span.End()
	database.TagOtelTrace(span, userStoreTable, "UPDATE", query)

	result, err := s.db.ExecContext(ctx, query, user.Username, user.Email, user.Bio, user.ID)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "update failure")

		return err
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "fetch affected rows failure")

		return err
	}

	if rowsAffected == 0 {
		return sql.ErrNoRows
	}

	return nil
}
