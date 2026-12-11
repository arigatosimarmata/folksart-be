#!/bin/sh

# The MySQL image sources this non-executable file when initializing a new volume.
(
    set -e
    case "${FOLKSART_DB_PASSWORD:-}" in
        ""|*[!0-9a-fA-F]*)
            printf '%s\n' 'FOLKSART_DB_PASSWORD must contain 64 hex digits.' >&2
            exit 1
            ;;
    esac
    if [ "${#FOLKSART_DB_PASSWORD}" -ne 64 ]; then
        printf '%s\n' 'FOLKSART_DB_PASSWORD must contain 64 hex digits.' >&2
        exit 1
    fi

    docker_process_sql --database=folksart_iam <<SQL
CREATE USER IF NOT EXISTS 'iam_app'@'%' IDENTIFIED BY '${FOLKSART_DB_PASSWORD}';
GRANT SELECT, INSERT, UPDATE, DELETE ON folksart_iam.* TO 'iam_app'@'%';
SQL
)
