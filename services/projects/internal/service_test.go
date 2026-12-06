package internal

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

type memoryRepo struct {
	projects  map[uuid.UUID]*Project
	members   map[uuid.UUID]map[uuid.UUID]*Membership
	createErr error
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{projects: map[uuid.UUID]*Project{}, members: map[uuid.UUID]map[uuid.UUID]*Membership{}}
}
func (r *memoryRepo) CreateProject(_ context.Context, p *Project) error {
	if r.createErr != nil {
		return r.createErr
	}
	copy := *p
	r.projects[p.ID] = &copy
	r.members[p.ID] = map[uuid.UUID]*Membership{}
	r.members[p.ID][p.OwnerID] = &Membership{ID: uuid.New(), ProjectID: p.ID, UserID: p.OwnerID, Role: RoleOwner}
	return nil
}
func (r *memoryRepo) ListProjects(context.Context, uuid.UUID, int, int, string, string) ([]Project, error) {
	return nil, nil
}
func (r *memoryRepo) GetProject(_ context.Context, id uuid.UUID) (*Project, error) {
	p, ok := r.projects[id]
	if !ok || p.DeletedAt != nil {
		return nil, ErrNotFound
	}
	copy := *p
	return &copy, nil
}
func (r *memoryRepo) UpdateProject(context.Context, uuid.UUID, string, *string, string) (*Project, error) {
	return nil, nil
}
func (r *memoryRepo) DeleteProject(_ context.Context, id uuid.UUID) error {
	p, err := r.GetProject(context.Background(), id)
	if err != nil {
		return err
	}
	now := p.UpdatedAt
	p.DeletedAt = &now
	return nil
}
func (r *memoryRepo) GetMembership(_ context.Context, p, u uuid.UUID) (*Membership, error) {
	m, ok := r.members[p][u]
	if !ok {
		return nil, ErrNotFound
	}
	copy := *m
	return &copy, nil
}
func (r *memoryRepo) ListMembers(_ context.Context, p uuid.UUID) ([]Membership, error) {
	items := []Membership{}
	for _, m := range r.members[p] {
		items = append(items, *m)
	}
	return items, nil
}
func (r *memoryRepo) AddMember(_ context.Context, p, u uuid.UUID, role Role) (*Membership, error) {
	if _, ok := r.members[p][u]; ok {
		return nil, ErrConflict
	}
	m := &Membership{ID: uuid.New(), ProjectID: p, UserID: u, Role: role}
	r.members[p][u] = m
	return m, nil
}
func (r *memoryRepo) UpdateMemberRole(_ context.Context, p, u uuid.UUID, role Role) (*Membership, error) {
	m, err := r.GetMembership(context.Background(), p, u)
	if err != nil {
		return nil, err
	}
	m.Role = role
	r.members[p][u] = m
	return m, nil
}
func (r *memoryRepo) RemoveMember(_ context.Context, p, u uuid.UUID) error {
	if _, ok := r.members[p][u]; !ok {
		return ErrNotFound
	}
	delete(r.members[p], u)
	return nil
}

func TestCreateGeneratesIDAndAddsOwner(t *testing.T) {
	repo := newMemoryRepo()
	svc := NewService(repo)
	owner := uuid.New()
	p, err := svc.Create(context.Background(), owner, "  Demo ", " description ")
	if err != nil {
		t.Fatal(err)
	}
	if p.ID == uuid.Nil {
		t.Fatal("project ID was not generated")
	}
	if p.OwnerID != owner {
		t.Fatalf("owner = %s, want %s", p.OwnerID, owner)
	}
	m, err := repo.GetMembership(context.Background(), p.ID, owner)
	if err != nil {
		t.Fatal(err)
	}
	if m.Role != RoleOwner {
		t.Fatalf("role = %s, want OWNER", m.Role)
	}
	if p.Name != "Demo" || p.Description != "description" {
		t.Fatalf("input was not normalized: %+v", p)
	}
}
func TestCreateFailureDoesNotReturnProject(t *testing.T) {
	repo := newMemoryRepo()
	repo.createErr = errors.New("membership insert failed")
	svc := NewService(repo)
	if _, err := svc.Create(context.Background(), uuid.New(), "Demo", ""); err == nil {
		t.Fatal("expected error")
	}
}
func TestMemberCannotReadAnotherProject(t *testing.T) {
	repo := newMemoryRepo()
	svc := NewService(repo)
	owner := uuid.New()
	p, err := svc.Create(context.Background(), owner, "Demo", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Get(context.Background(), p.ID, uuid.New())
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v, want membership not found", err)
	}
}
func TestViewerCannotAddMembersAndOwnerCannotBeRemoved(t *testing.T) {
	repo := newMemoryRepo()
	svc := NewService(repo)
	owner, viewer := uuid.New(), uuid.New()
	p, _ := svc.Create(context.Background(), owner, "Demo", "")
	if _, err := svc.AddMember(context.Background(), p.ID, owner, viewer, RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AddMember(context.Background(), p.ID, viewer, uuid.New(), RoleViewer); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer add returned %v", err)
	}
	if err := svc.RemoveMember(context.Background(), p.ID, owner, owner); !errors.Is(err, ErrForbidden) {
		t.Fatalf("owner removal returned %v", err)
	}
}
func TestInvalidProjectInput(t *testing.T) {
	svc := NewService(newMemoryRepo())
	if _, err := svc.Create(context.Background(), uuid.New(), "  ", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid", err)
	}
}
