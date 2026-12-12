package repositories

import (
	"errors"
	"testing"

	"folksart-be/backend-golang/errs"
	mysqldriver "github.com/go-sql-driver/mysql"
)

func TestWrapDuplicateEntryMaps1062ToConflict(t *testing.T) {
	dupErr := &mysqldriver.MySQLError{Number: 1062, Message: "Duplicate entry 'x' for key 'uk_test'"}
	wrapped := wrapDuplicateEntry(dupErr, "duplicate resource", "store resource")
	if !errors.Is(wrapped, errs.ErrConflict) {
		t.Fatalf("expected ErrConflict for MySQL 1062, got %v", wrapped)
	}

	otherMySQLErr := &mysqldriver.MySQLError{Number: 1216, Message: "Foreign key constraint fails"}
	wrappedOther := wrapDuplicateEntry(otherMySQLErr, "duplicate resource", "store resource")
	if errors.Is(wrappedOther, errs.ErrConflict) {
		t.Fatalf("did not expect ErrConflict for MySQL 1216, got %v", wrappedOther)
	}

	plainErr := errors.New("connection lost")
	wrappedPlain := wrapDuplicateEntry(plainErr, "duplicate resource", "store resource")
	if errors.Is(wrappedPlain, errs.ErrConflict) {
		t.Fatalf("did not expect ErrConflict for non-MySQL error, got %v", wrappedPlain)
	}
}
