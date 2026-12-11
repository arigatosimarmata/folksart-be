package repositories

import (
	"context"
	"database/sql"
	"log"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"github.com/google/uuid"
)

type mysqlAccessReviewRepository struct {
	db *sql.DB
}

func NewAccessReviewRepository(db *sql.DB) domain.AccessReviewRepository {
	return &mysqlAccessReviewRepository{db: db}
}

func (r *mysqlAccessReviewRepository) ListInTenant(ctx context.Context, tenantID string) ([]domain.AccessReview, error) {
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, `
		SELECT id, tenant_id, name, status, due_at, created_at
		FROM access_reviews WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 50
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.AccessReview, 0)
	for rows.Next() {
		var rev domain.AccessReview
		if err := rows.Scan(&rev.ID, &rev.TenantID, &rev.Name, &rev.Status, &rev.DueAt, &rev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, rev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	for i := range out {
		items, err := r.listItems(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Items = items
	}
	return out, nil
}

func (r *mysqlAccessReviewRepository) GetByIDInTenant(ctx context.Context, tenantID, id string) (*domain.AccessReview, error) {
	var rev domain.AccessReview
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, tenant_id, name, status, due_at, created_at
		FROM access_reviews WHERE tenant_id = ? AND id = ? LIMIT 1
	`, tenantID, id).Scan(&rev.ID, &rev.TenantID, &rev.Name, &rev.Status, &rev.DueAt, &rev.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	items, err := r.listItems(ctx, rev.ID)
	if err != nil {
		return nil, err
	}
	rev.Items = items
	return &rev, nil
}

func (r *mysqlAccessReviewRepository) listItems(ctx context.Context, reviewID string) ([]domain.AccessReviewItem, error) {
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, `
		SELECT i.id, i.review_id, i.membership_id, tm.user_id, u.name, i.role_id, r.name, i.reviewer_id, i.decision, i.decided_at
		FROM access_review_items i
		INNER JOIN tenant_memberships tm ON tm.id = i.membership_id
		INNER JOIN iam_users u ON u.id = tm.user_id
		INNER JOIN roles r ON r.id = i.role_id
		WHERE i.review_id = ?
		ORDER BY u.name ASC, r.name ASC
	`, reviewID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]domain.AccessReviewItem, 0)
	for rows.Next() {
		var it domain.AccessReviewItem
		var reviewer sql.NullString
		var decided sql.NullTime
		if err := rows.Scan(&it.ID, &it.ReviewID, &it.MembershipID, &it.UserID, &it.UserName, &it.RoleID, &it.RoleName, &reviewer, &it.Decision, &decided); err != nil {
			return nil, err
		}
		if reviewer.Valid {
			it.ReviewerID = &reviewer.String
		}
		if decided.Valid {
			t := decided.Time.UTC()
			it.DecidedAt = &t
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

func (r *mysqlAccessReviewRepository) CreateCampaignWithTenantRoles(ctx context.Context, rev *domain.AccessReview) error {
	log.Printf("[ALERT QUERY] INSERT access_reviews campaign=%s tenant=%s", rev.ID, rev.TenantID)
	exec := getTxOrDB(ctx, r.db)
	if _, err := exec.ExecContext(ctx, `
		INSERT INTO access_reviews (id, tenant_id, name, status, due_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, rev.ID, rev.TenantID, rev.Name, rev.Status, rev.DueAt.UTC(), rev.CreatedAt.UTC()); err != nil {
		return err
	}
	rows, err := exec.QueryContext(ctx, `
		SELECT ur.membership_id, ur.role_id
		FROM user_roles ur
		INNER JOIN tenant_memberships tm ON tm.id = ur.membership_id
		WHERE tm.tenant_id = ? AND tm.status = 'active' AND (ur.expires_at IS NULL OR ur.expires_at > UTC_TIMESTAMP(6))
	`, rev.TenantID)
	if err != nil {
		return err
	}
	type pair struct{ memID, roleID string }
	var pairs []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.memID, &p.roleID); err != nil {
			_ = rows.Close()
			return err
		}
		pairs = append(pairs, p)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, p := range pairs {
		v7, _ := uuid.NewV7()
		if _, err := exec.ExecContext(ctx, `
			INSERT INTO access_review_items (id, review_id, membership_id, role_id, decision)
			VALUES (?, ?, ?, ?, 'pending')
		`, v7.String(), rev.ID, p.memID, p.roleID); err != nil {
			return err
		}
	}
	return nil
}

func (r *mysqlAccessReviewRepository) GetItemInTenant(ctx context.Context, tenantID, reviewID, itemID string) (*domain.AccessReviewItem, error) {
	var it domain.AccessReviewItem
	var reviewer sql.NullString
	var decided sql.NullTime
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT i.id, i.review_id, i.membership_id, tm.user_id, u.name, i.role_id, rl.name, i.reviewer_id, i.decision, i.decided_at
		FROM access_review_items i
		INNER JOIN access_reviews rev ON rev.id = i.review_id
		INNER JOIN tenant_memberships tm ON tm.id = i.membership_id
		INNER JOIN iam_users u ON u.id = tm.user_id
		INNER JOIN roles rl ON rl.id = i.role_id
		WHERE rev.tenant_id = ? AND i.review_id = ? AND i.id = ?
		LIMIT 1
	`, tenantID, reviewID, itemID).Scan(&it.ID, &it.ReviewID, &it.MembershipID, &it.UserID, &it.UserName, &it.RoleID, &it.RoleName, &reviewer, &it.Decision, &decided)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if reviewer.Valid {
		it.ReviewerID = &reviewer.String
	}
	if decided.Valid {
		t := decided.Time.UTC()
		it.DecidedAt = &t
	}
	return &it, nil
}

func (r *mysqlAccessReviewRepository) CertifyItemConditional(ctx context.Context, reviewID, itemID, reviewerID, decision string, decidedAt time.Time) (bool, error) {
	log.Printf("[ALERT QUERY] UPDATE access_review_items id=%s decision=%s", itemID, decision)
	res, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE access_review_items
		SET reviewer_id = ?, decision = ?, decided_at = ?
		WHERE id = ? AND review_id = ? AND decision = 'pending'
	`, reviewerID, decision, decidedAt.UTC(), itemID, reviewID)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected == 1, err
}

func (r *mysqlAccessReviewRepository) CompleteCampaignIfAllDecided(ctx context.Context, reviewID string) (bool, error) {
	exec := getTxOrDB(ctx, r.db)
	var pending int
	if err := exec.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM access_review_items WHERE review_id = ? AND decision = 'pending'
	`, reviewID).Scan(&pending); err != nil {
		return false, err
	}
	if pending > 0 {
		return false, nil
	}
	log.Printf("[ALERT QUERY] UPDATE access_reviews status=completed id=%s", reviewID)
	_, err := exec.ExecContext(ctx, `UPDATE access_reviews SET status = 'completed' WHERE id = ? AND status = 'open'`, reviewID)
	return err == nil, err
}
