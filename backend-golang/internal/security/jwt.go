package security

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/internal/domain"
)

type Claims struct {
	UserID    string `json:"userId"`
	Role      string `json:"role"`
	KYCStatus string `json:"kycStatus"`
	jwt.RegisteredClaims
}

type JWTTokenValidator struct{}

// NewTokenValidator creates a new TokenValidator instance implementing domain.TokenValidator
func NewTokenValidator() domain.TokenValidator {
	return &JWTTokenValidator{}
}

func (v *JWTTokenValidator) ValidateToken(tokenString string) (string, string, string, error) {
	claims, err := ValidateToken(tokenString)
	if err != nil {
		return "", "", "", err
	}
	return claims.UserID, claims.Role, claims.KYCStatus, nil
}

func getJWTKey() []byte {
	key := config.AppConfig.JWTSecretKey
	if key == "" {
		key = "default_secret_key_for_development_only"
	}
	return []byte(key)
}

func HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(bytes), err
}

func CheckPasswordHash(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

func GenerateToken(userID, role, kycStatus string) (string, error) {
	expirationTime := time.Now().Add(15 * time.Minute)
	claims := &Claims{
		UserID:    userID,
		Role:      role,
		KYCStatus: kycStatus,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(getJWTKey())
}

func GenerateRefreshToken() (string, string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", "", fmt.Errorf("failed to generate random bytes: %w", err)
	}
	token := hex.EncodeToString(bytes)
	hash, err := HashPassword(token)
	if err != nil {
		return "", "", fmt.Errorf("failed to hash refresh token: %w", err)
	}
	return token, hash, nil
}

func ValidateToken(tokenString string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return getJWTKey(), nil
	})

	if err != nil {
		return nil, err
	}

	if claims, ok := token.Claims.(*Claims); ok && token.Valid {
		return claims, nil
	}

	return nil, errors.New("invalid token claims")
}
