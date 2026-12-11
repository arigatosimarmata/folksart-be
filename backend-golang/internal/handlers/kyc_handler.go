package handlers

import (
	"fmt"
	"path/filepath"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
	"github.com/gofiber/fiber/v2"
)

type KYCHandler struct {
	usecase domain.KYCUsecase
}

func NewKYCHandler(u domain.KYCUsecase) *KYCHandler {
	return &KYCHandler{usecase: u}
}

// Submit godoc
// @Summary Submit KYC document metadata
// @Description Submit KYC document metadata entries for the authenticated user in their active tenant
// @Tags KYC
// @Accept json
// @Produce json
// @Param id path string true "User ID"
// @Param Idempotency-Key header string false "Idempotency key"
// @Param request body []dto.KYCDocumentDTO true "KYC document metadata list"
// @Success 200 {object} httputil.Response{data=dto.KYCStatusResponse}
// @Security BearerAuth
// @Router /users/{id}/kyc [post]
func (h *KYCHandler) Submit(c *fiber.Ctx) error {
	userID := c.Params("id")
	if userID == "" {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	var reqDocs []dto.KYCDocumentDTO
	if err := c.BodyParser(&reqDocs); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	domainDocs := make([]domain.KYCDocument, 0, len(reqDocs))
	for _, d := range reqDocs {
		domainDocs = append(domainDocs, domain.KYCDocument{
			DocType:    d.DocType,
			FileName:   d.FileName,
			MimeType:   d.MimeType,
			FileSize:   d.FileSize,
			SHA256Hash: d.SHA256Hash,
		})
	}

	resp, err := h.usecase.SubmitKYC(c.UserContext(), userID, c.Get("Idempotency-Key"), domainDocs)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "KYC submitted successfully", mapKYCStatusToDTO(resp), nil)
}

// Status godoc
// @Summary Get KYC verification status
// @Description Retrieve KYC verification state and submitted document metadata for a user within caller tenant
// @Tags KYC
// @Produce json
// @Param id path string true "User ID"
// @Success 200 {object} httputil.Response{data=dto.KYCStatusResponse}
// @Security BearerAuth
// @Router /users/{id}/kyc [get]
func (h *KYCHandler) Status(c *fiber.Ctx) error {
	userID := c.Params("id")
	if userID == "" {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	resp, err := h.usecase.GetKYCStatus(c.UserContext(), userID)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "Success", mapKYCStatusToDTO(resp), nil)
}

// Review godoc
// @Summary Review KYC verification
// @Description Approve or reject a pending KYC submission (reviewer attribution derived from authenticated actor)
// @Tags KYC
// @Accept json
// @Produce json
// @Param id path string true "User ID"
// @Param Idempotency-Key header string false "Idempotency key"
// @Param request body dto.KYCReviewRequest true "KYC review decision"
// @Success 200 {object} httputil.Response{data=dto.KYCStatusResponse}
// @Security BearerAuth
// @Router /users/{id}/kyc [patch]
func (h *KYCHandler) Review(c *fiber.Ctx) error {
	userID := c.Params("id")
	if userID == "" {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	var req dto.KYCReviewRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	resp, err := h.usecase.ReviewKYC(c.UserContext(), userID, c.Get("Idempotency-Key"), req.Status, req.Note)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "KYC reviewed successfully", mapKYCStatusToDTO(resp), nil)
}

func (h *KYCHandler) UploadToken(c *fiber.Ctx) error {
	userID := c.Params("id")
	if transferUC, ok := h.usecase.(domain.KYCTransferUsecase); ok {
		var req dto.KYCUploadURLRequest
		if len(c.Body()) > 0 {
			if err := c.BodyParser(&req); err != nil {
				return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
			}
			resp, err := transferUC.RequestUploadURL(c.UserContext(), userID, domain.KYCDocument{
				DocType:    req.DocType,
				FileName:   req.FileName,
				MimeType:   req.MimeType,
				FileSize:   req.FileSize,
				SHA256Hash: req.SHA256Hash,
			})
			if err != nil {
				return httputil.WriteErrorResponse(c, err)
			}
			return httputil.WriteSuccessResponse(c, "Upload URL issued", map[string]any{
				"documentId":       resp.DocumentID,
				"verificationId":   resp.VerificationID,
				"uploadUrl":        resp.UploadURL,
				"uploadToken":      resp.UploadToken,
				"bucketStage":      resp.BucketStage,
				"expiresInSeconds": resp.ExpiresInSeconds,
				"requiredMethod":   resp.RequiredMethod,
			}, nil)
		}
	}
	resp, err := h.usecase.IssueUploadToken(c.UserContext(), userID)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "Success", resp, nil)
}

// QuarantineUpload receives binary bytes for a signed 2m quarantine upload URL, runs magic-byte + AV scan, and moves clean files to KMS-encrypted storage.
func (h *KYCHandler) QuarantineUpload(c *fiber.Ctx) error {
	transferUC, ok := h.usecase.(domain.KYCTransferUsecase)
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrForbidden)
	}
	token := c.Params("token")
	res, err := transferUC.UploadAndScanQuarantine(c.UserContext(), token, c.Body())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Quarantine upload scanned", map[string]any{
		"documentId":     res.DocumentID,
		"verificationId": res.VerificationID,
		"scanStatus":     res.ScanStatus,
		"bucketStage":    res.BucketStage,
		"kycStatus":      res.KYCStatus,
		"threat":         res.Threat,
	}, nil)
}

// DocumentDownloadURL issues a 60s signed download URL for clean KYC documents with PII access audit logging.
func (h *KYCHandler) DocumentDownloadURL(c *fiber.Ctx) error {
	transferUC, ok := h.usecase.(domain.KYCTransferUsecase)
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrForbidden)
	}
	res, err := transferUC.RequestDownloadURL(c.UserContext(), c.Params("doc_id"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Download URL issued", map[string]any{
		"documentId":       res.DocumentID,
		"fileName":         res.FileName,
		"mimeType":         res.MimeType,
		"fileSize":         res.FileSize,
		"downloadUrl":      res.DownloadURL,
		"expiresInSeconds": res.ExpiresInSeconds,
	}, nil)
}

// DocumentDownloadContent validates the 60s signed download token and streams decrypted clean document bytes.
func (h *KYCHandler) DocumentDownloadContent(c *fiber.Ctx) error {
	transferUC, ok := h.usecase.(domain.KYCTransferUsecase)
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrForbidden)
	}
	data, fileName, mimeType, err := transferUC.DownloadCleanDocument(c.UserContext(), c.Params("doc_id"), c.Query("token"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	safeName := filepath.Base(fileName)
	c.Set("Content-Type", mimeType)
	c.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", safeName))
	c.Set("Cache-Control", "no-store")
	c.Set("X-Content-Type-Options", "nosniff")
	return c.Send(data)
}

// EscalateHighRisk flags a pending KYC submission for mandatory 2nd-checker decision.
func (h *KYCHandler) EscalateHighRisk(c *fiber.Ctx) error {
	transferUC, ok := h.usecase.(domain.KYCTransferUsecase)
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrForbidden)
	}
	var req dto.KYCEscalateRequest
	if len(c.Body()) > 0 {
		if err := c.BodyParser(&req); err != nil {
			return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
		}
	}
	resp, err := transferUC.EscalateHighRisk(c.UserContext(), c.Params("id"), req.Note)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "KYC escalated to high-risk 2nd checker", mapKYCStatusToDTO(resp), nil)
}

// CheckHighRisk executes the 2nd-checker final decision on a high-risk KYC submission (SOD-02 + Step-Up MFA).
func (h *KYCHandler) CheckHighRisk(c *fiber.Ctx) error {
	transferUC, ok := h.usecase.(domain.KYCTransferUsecase)
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrForbidden)
	}
	var req dto.KYCCheckerDecisionRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	resp, err := transferUC.CheckHighRiskKYC(c.UserContext(), c.Params("id"), c.Get("Idempotency-Key"), req.Status, req.Note)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "High-risk KYC checked", mapKYCStatusToDTO(resp), nil)
}

func mapKYCStatusToDTO(s *domain.KYCStatus) dto.KYCStatusResponse {
	res := dto.KYCStatusResponse{
		UserID:          s.UserID,
		Status:          s.Status,
		IsHighRisk:      s.IsHighRisk,
		ReviewedBy:      s.ReviewedBy,
		CheckerID:       s.CheckerID,
		RejectionReason: s.RejectionReason,
		Documents:       make([]dto.KYCDocumentDTO, 0),
	}

	if s.SubmittedAt != nil {
		t := s.SubmittedAt.Format("2006-01-02 15:04:05")
		res.SubmittedAt = &t
	}
	if s.ReviewedAt != nil {
		t := s.ReviewedAt.Format("2006-01-02 15:04:05")
		res.ReviewedAt = &t
	}

	for _, d := range s.Documents {
		res.Documents = append(res.Documents, dto.KYCDocumentDTO{
			ID:            d.ID,
			DocType:       d.DocType,
			BucketStage:   d.BucketStage,
			UploadPending: d.UploadPending(),
			FileName:      d.FileName,
			MimeType:      d.MimeType,
			FileSize:      d.FileSize,
			SHA256Hash:    d.SHA256Hash,
			CreatedAt:     d.CreatedAt.Format("2006-01-02 15:04:05"),
		})
	}

	return res
}
