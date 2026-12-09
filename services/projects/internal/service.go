package internal

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

var (
	ErrForbidden = errors.New("forbidden")
	ErrInvalid   = errors.New("invalid input")
)

type Service struct{ repo Repository }

func NewService(repo Repository) *Service { return &Service{repo: repo} }

func (s *Service) Create(ctx context.Context, owner uuid.UUID, name, description string) (*Project, error) {
	name = strings.TrimSpace(name)
	description = strings.TrimSpace(description)
	if name == "" || len(name) > 120 || len(description) > 2000 {
		return nil, ErrInvalid
	}
	p := &Project{ID: uuid.New(), Name: name, Description: description, OwnerID: owner, Status: "ACTIVE"}
	if err := s.repo.CreateProject(ctx, p); err != nil {
		return nil, fmt.Errorf("create project: %w", err)
	}
	return s.repo.GetProject(ctx, p.ID)
}
func (s *Service) List(ctx context.Context, user uuid.UUID, limit, offset int, search, status string) ([]Project, error) {
	return s.repo.ListProjects(ctx, user, limit, offset, strings.TrimSpace(search), status)
}
func (s *Service) Get(ctx context.Context, project, user uuid.UUID) (*Project, error) {
	if _, err := s.requireMember(ctx, project, user); err != nil {
		return nil, err
	}
	return s.repo.GetProject(ctx, project)
}
func (s *Service) Update(ctx context.Context, project, user uuid.UUID, name string, description *string, status string) (*Project, error) {
	m, err := s.requireMember(ctx, project, user)
	if err != nil {
		return nil, err
	}
	if m.Role != RoleOwner && m.Role != RoleAdmin {
		return nil, ErrForbidden
	}
	name = strings.TrimSpace(name)
	if name != "" && len(name) > 120 {
		return nil, ErrInvalid
	}
	if description != nil {
		v := strings.TrimSpace(*description)
		if len(v) > 2000 {
			return nil, ErrInvalid
		}
		description = &v
	}
	if status != "" && status != "ACTIVE" && status != "ARCHIVED" {
		return nil, ErrInvalid
	}
	if name == "" && description == nil && status == "" {
		return nil, ErrInvalid
	}
	return s.repo.UpdateProject(ctx, project, name, description, status)
}
func (s *Service) Delete(ctx context.Context, project, user uuid.UUID) error {
	m, err := s.requireMember(ctx, project, user)
	if err != nil {
		return err
	}
	if m.Role != RoleOwner {
		return ErrForbidden
	}
	return s.repo.DeleteProject(ctx, project)
}
func (s *Service) Members(ctx context.Context, project, user uuid.UUID) ([]Membership, error) {
	if _, err := s.requireMember(ctx, project, user); err != nil {
		return nil, err
	}
	return s.repo.ListMembers(ctx, project)
}
func (s *Service) AddMember(ctx context.Context, project, actor, target uuid.UUID, role Role) (*Membership, error) {
	m, err := s.requireMember(ctx, project, actor)
	if err != nil {
		return nil, err
	}
	if m.Role != RoleOwner && m.Role != RoleAdmin {
		return nil, ErrForbidden
	}
	if !validRole(role) || role == RoleOwner {
		return nil, ErrInvalid
	}
	return s.repo.AddMember(ctx, project, target, role)
}
func (s *Service) UpdateMember(ctx context.Context, project, actor, target uuid.UUID, role Role) (*Membership, error) {
	m, err := s.requireMember(ctx, project, actor)
	if err != nil {
		return nil, err
	}
	if m.Role != RoleOwner && m.Role != RoleAdmin {
		return nil, ErrForbidden
	}
	if !validRole(role) || role == RoleOwner {
		return nil, ErrInvalid
	}
	current, err := s.repo.GetMembership(ctx, project, target)
	if err != nil {
		return nil, err
	}
	if current.Role == RoleOwner {
		return nil, ErrForbidden
	}
	return s.repo.UpdateMemberRole(ctx, project, target, role)
}
func (s *Service) RemoveMember(ctx context.Context, project, actor, target uuid.UUID) error {
	m, err := s.requireMember(ctx, project, actor)
	if err != nil {
		return err
	}
	if m.Role != RoleOwner && m.Role != RoleAdmin {
		return ErrForbidden
	}
	current, err := s.repo.GetMembership(ctx, project, target)
	if err != nil {
		return err
	}
	if current.Role == RoleOwner {
		return ErrForbidden
	}
	return s.repo.RemoveMember(ctx, project, target)
}
func (s *Service) requireMember(ctx context.Context, project, user uuid.UUID) (*Membership, error) {
	if _, err := s.repo.GetProject(ctx, project); err != nil {
		return nil, err
	}
	m, err := s.repo.GetMembership(ctx, project, user)
	if err != nil {
		return nil, err
	}
	return m, nil
}
