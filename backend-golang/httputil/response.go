package httputil

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/logger"
	"github.com/gofiber/fiber/v2"
	"go.uber.org/zap"
)

type Response struct {
	Code      string      `json:"code"`
	Message   string      `json:"message"`
	Data      interface{} `json:"data,omitempty"`
	Errors    interface{} `json:"errors,omitempty"`
	Meta      interface{} `json:"meta,omitempty"`
	RequestID string      `json:"requestId,omitempty"`
}

func defaultMeta(meta interface{}) interface{} {
	if meta != nil {
		return meta
	}
	return map[string]string{
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
}

func requestID(c *fiber.Ctx) string {
	if id := ctxutil.GetRequestID(c.UserContext()); id != "" {
		return id
	}
	return c.GetRespHeader("X-Request-ID")
}

func WriteSuccessResponse(c *fiber.Ctx, message string, data interface{}, meta interface{}) error {
	return WriteStatusSuccessResponse(c, http.StatusOK, message, data, meta)
}

func WriteAcceptedResponse(c *fiber.Ctx, message string, data interface{}, meta interface{}) error {
	return WriteStatusSuccessResponse(c, http.StatusAccepted, message, data, meta)
}

func WriteStatusSuccessResponse(c *fiber.Ctx, status int, message string, data interface{}, meta interface{}) error {
	return c.Status(status).JSON(Response{
		Code:      errs.CodeSuccess,
		Message:   message,
		Data:      data,
		Meta:      defaultMeta(meta),
		RequestID: requestID(c),
	})
}

func WriteErrorResponse(c *fiber.Ctx, err error) error {
	resolved := errs.Resolve(err)
	if resolved.RetryAfterSeconds > 0 {
		c.Set("Retry-After", strconv.Itoa(resolved.RetryAfterSeconds))
	}
	return c.Status(resolved.StatusCode).JSON(Response{
		Code:      resolved.Code,
		Message:   resolved.Message,
		Data:      resolved.Data,
		Errors:    resolved.Errors,
		Meta:      defaultMeta(nil),
		RequestID: requestID(c),
	})
}

func WriteValidationErrorResponse(c *fiber.Ctx, validationErrors interface{}) error {
	return c.Status(http.StatusBadRequest).JSON(Response{
		Code:      errs.CodeValidationFailed,
		Message:   "Validation failed",
		Errors:    validationErrors,
		Data:      validationErrors,
		Meta:      defaultMeta(nil),
		RequestID: requestID(c),
	})
}

// NewFiberErrorHandler implements centralized Log-Once error handling for Fiber v2.
func NewFiberErrorHandler(l *logger.Logger) fiber.ErrorHandler {
	return func(c *fiber.Ctx, err error) error {
		var fiberErr *fiber.Error
		if errors.As(err, &fiberErr) {
			code := errs.CodeInternalError
			switch fiberErr.Code {
			case http.StatusBadRequest:
				code = errs.CodeValidationFailed
			case http.StatusUnauthorized:
				code = errs.CodeUnauthorized
			case http.StatusForbidden:
				code = errs.CodeForbidden
			case http.StatusNotFound:
				code = errs.CodeNotFound
			case http.StatusConflict:
				code = errs.CodeConflict
			case http.StatusUnprocessableEntity:
				code = errs.CodeUnprocessableEntity
			case http.StatusTooManyRequests:
				code = errs.CodeRateLimited
			case http.StatusServiceUnavailable:
				code = errs.CodeServiceUnavailable
			}
			msg := fiberErr.Message
			if fiberErr.Code >= 500 && l != nil {
				l.For(c.UserContext()).Error("http_internal_error",
					zap.Int("http.status", fiberErr.Code),
					zap.String("http.path", c.Route().Path),
					zap.Error(err))
				msg = "internal server error"
			}
			return c.Status(fiberErr.Code).JSON(Response{
				Code:      code,
				Message:   msg,
				Meta:      defaultMeta(nil),
				RequestID: requestID(c),
			})
		}

		resolved := errs.Resolve(err)
		if resolved.StatusCode >= 500 && l != nil {
			l.For(c.UserContext()).Error("http_unhandled_error",
				zap.Int("http.status", resolved.StatusCode),
				zap.String("error_code", resolved.Code),
				zap.String("http.path", c.Route().Path),
				zap.Error(err))
		}
		return WriteErrorResponse(c, resolved)
	}
}
