package repositories

import (
	"errors"
	"fmt"

	"folksart-be/backend-golang/errs"
	mysqldriver "github.com/go-sql-driver/mysql"
)

func isMySQLDuplicateEntry(err error) bool {
	var me *mysqldriver.MySQLError
	return errors.As(err, &me) && me.Number == 1062
}

func wrapDuplicateEntry(err error, conflictMsg, fallbackOp string) error {
	if isMySQLDuplicateEntry(err) {
		return fmt.Errorf("%w: %s", errs.ErrConflict, conflictMsg)
	}
	return fmt.Errorf("%s: %w", fallbackOp, err)
}
