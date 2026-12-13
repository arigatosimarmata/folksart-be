package handlers

import (
	"fmt"
	"path/filepath"
	"strconv"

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

// UploadToken godoc
// @Summary Request presigned KYC quarantine upload URL
// @Description Register pending KYC document metadata and issue a 2-minute signed quarantine PUT URL
// @Tags KYC
// @Accept json
// @Produce json
// @Param id path string true "User ID"
// @Param request body dto.KYCUploadURLRequest true "KYC document upload request (docType: KTP, PASSPORT, SELFIE, SELFIE_WITH_KTP, NPWP, SIM, KK, OTHER)"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /users/{id}/kyc/upload-url [post]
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

// QuarantineUpload godoc
// @Summary Upload KYC binary document to quarantine
// @Description Receive raw image/PDF bytes for a signed 2m upload token, verify SHA-256 + magic bytes + ClamAV scan, and encrypt to clean storage
// @Tags KYC
// @Accept application/octet-stream
// @Produce json
// @Param token path string true "Signed quarantine upload token"
// @Success 200 {object} httputil.Response
// @Router /kyc/quarantine-upload/{token} [put]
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

// DocumentDownloadURL godoc
// @Summary Request signed KYC document download URL
// @Description Issue a 60s signed download URL for clean KYC documents with PII access audit logging
// @Tags KYC
// @Produce json
// @Param doc_id path string true "KYC Document ID"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /documents/{doc_id} [get]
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

// DocumentDownloadContent godoc
// @Summary Download decrypted clean KYC document bytes
// @Description Validate signed 60s download token and stream decrypted clean KYC document bytes
// @Tags KYC
// @Produce application/octet-stream
// @Param doc_id path string true "KYC Document ID"
// @Param token query string true "Signed download token"
// @Success 200 {file} file
// @Router /documents/{doc_id}/content [get]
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

// EscalateHighRisk godoc
// @Summary Escalate KYC verification to high-risk 2nd checker
// @Description Flag a pending KYC submission as high-risk for mandatory 2nd-checker decision
// @Tags KYC
// @Accept json
// @Produce json
// @Param id path string true "Target User ID"
// @Param request body dto.KYCEscalateRequest false "Escalation note"
// @Success 200 {object} httputil.Response{data=dto.KYCStatusResponse}
// @Security BearerAuth
// @Router /users/{id}/kyc/escalate [post]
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

// CheckHighRisk godoc
// @Summary High-risk KYC 2nd-checker decision
// @Description Execute 2nd-checker decision on high-risk KYC (SOD-02 + Step-Up MFA < 5m)
// @Tags KYC
// @Accept json
// @Produce json
// @Param id path string true "Target User ID"
// @Param Idempotency-Key header string false "Idempotency key"
// @Param request body dto.KYCCheckerDecisionRequest true "2nd-checker decision"
// @Success 200 {object} httputil.Response{data=dto.KYCStatusResponse}
// @Security BearerAuth
// @Router /users/{id}/kyc/check [post]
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

// UpsertIdentity godoc
// @Summary Submit or update KTP / identity biodata for KYC
// @Description Validate NIK/NPWP and biodata, blind-index NIK, encrypt payload with KMS envelope DEK, and record KYC consent
// @Tags KYC
// @Accept json
// @Produce json
// @Param id path string true "User ID"
// @Param Idempotency-Key header string false "Idempotency key"
// @Param request body dto.KYCIdentityUpsertRequest true "KTP and identity biodata payload"
// @Success 200 {object} httputil.Response{data=dto.KYCStatusResponse}
// @Security BearerAuth
// @Router /users/{id}/kyc/profile [put]
func (h *KYCHandler) UpsertIdentity(c *fiber.Ctx) error {
	profileUC, ok := h.usecase.(domain.KYCProfileAndQueueUsecase)
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
	}
	userID := c.Params("id")
	if userID == "" {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	var req dto.KYCIdentityUpsertRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	resp, err := profileUC.UpsertKYCIdentity(
		c.UserContext(),
		userID,
		c.Get("Idempotency-Key"),
		domain.KYCIdentityProfile{
			NIK:         req.NIK,
			FullName:    req.FullName,
			BirthPlace:  req.BirthPlace,
			BirthDate:   req.BirthDate,
			Address:     req.Address,
			Gender:      req.Gender,
			Nationality: req.Nationality,
			NPWP:        req.NPWP,
			Occupation:  req.Occupation,
		},
		req.AcceptKYCConsent,
		req.ConsentVersion,
		c.IP(),
	)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "KYC identity profile saved", mapKYCStatusToDTO(resp), nil)
}

// ListVerifications godoc
// @Summary List tenant KYC verifications queue
// @Description List tenant-scoped KYC verifications filtered by status for reviewers (without bulk PII decryption)
// @Tags KYC
// @Produce json
// @Param status query string false "Filter status (Pending, Verified, Failed, Suspicious, Rejected_Infected)"
// @Param page query int false "Page number (default 1)"
// @Param limit query int false "Page size (default 20, max 100)"
// @Success 200 {object} httputil.Response{data=[]dto.KYCStatusResponse}
// @Security BearerAuth
// @Router /kyc/verifications [get]
func (h *KYCHandler) ListVerifications(c *fiber.Ctx) error {
	profileUC, ok := h.usecase.(domain.KYCProfileAndQueueUsecase)
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
	}
	page, _ := strconv.Atoi(c.Query("page", "1"))
	limit, _ := strconv.Atoi(c.Query("limit", "20"))
	if page < 1 {
		page = 1
	}
	if limit <= 0 {
		limit = 20
	} else if limit > 100 {
		limit = 100
	}
	status := c.Query("status")
	items, total, err := profileUC.ListVerifications(c.UserContext(), status, page, limit)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	out := make([]dto.KYCStatusResponse, 0, len(items))
	for i := range items {
		itemCopy := items[i]
		out = append(out, mapKYCStatusToDTO(&itemCopy))
	}
	return httputil.WriteSuccessResponse(c, "KYC verifications", out, map[string]any{
		"total": total,
		"page":  page,
		"limit": limit,
	})
}

func mapKYCStatusToDTO(s *domain.KYCStatus) dto.KYCStatusResponse {
	res := dto.KYCStatusResponse{
		VerificationID:  s.VerificationID,
		UserID:          s.UserID,
		Status:          s.Status,
		IsHighRisk:      s.IsHighRisk,
		HasIdentity:     s.HasIdentity,
		ReviewedBy:      s.ReviewedBy,
		CheckerID:       s.CheckerID,
		RejectionReason: s.RejectionReason,
		Documents:       make([]dto.KYCDocumentDTO, 0),
	}
	if s.Identity != nil {
		res.Identity = &dto.KYCIdentityProfileDTO{
			NIK:         s.Identity.NIK,
			FullName:    s.Identity.FullName,
			BirthPlace:  s.Identity.BirthPlace,
			BirthDate:   s.Identity.BirthDate,
			Address:     s.Identity.Address,
			Gender:      s.Identity.Gender,
			Nationality: s.Identity.Nationality,
			NPWP:        s.Identity.NPWP,
			Occupation:  s.Identity.Occupation,
		}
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
