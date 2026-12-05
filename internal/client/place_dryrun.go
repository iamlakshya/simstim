package client

import (
	"context"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/image"
)

// PlaceRequestOptions holds the parsed inputs needed to build an automatic
// placement PlaceRequest from config defaults and explicit caller overrides.
type PlaceRequestOptions struct {
	Settings  Settings
	WallFlag  string
	Need      []string
	Agent     string
	Image     string
	Memory    int64
	HasMemory bool
	CPUs      int
	HasCPUs   bool
	Secrets   []string
	Expose    []string
	SSHKeys   []string
	AllowWake bool
}

// BuildPlaceRequest resolves memory, CPU, image, wall-floor, secret and
// `--need` inputs into a PlaceRequest for Place or EvaluatePlaceDryRun.
func BuildPlaceRequest(opts PlaceRequestOptions) (PlaceRequest, error) {
	spec, err := ParseNeedFlag(opts.Need)
	if err != nil {
		return PlaceRequest{}, err
	}
	minLevel, err := ResolveAutoMinLevel(opts.Settings, opts.WallFlag)
	if err != nil {
		return PlaceRequest{}, err
	}
	mem, memAuto, cpus, disk, err := effectivePlaceNeedWithAuto(opts.Settings, opts.Agent, opts.Memory, opts.HasMemory, opts.CPUs, opts.HasCPUs)
	if err != nil {
		return PlaceRequest{}, err
	}
	img := strings.TrimSpace(opts.Image)
	imgPinned := img != ""
	if img == "" {
		img = strings.TrimSpace(opts.Settings.Sandbox.Image)
	}
	if img == "" {
		img = image.DefaultRef + "@" + image.DefaultDigest
	}

	askedSecrets := append(append([]string(nil), opts.Settings.Sandbox.Secrets...), opts.Secrets...)
	secretNames := GatewaySecretNames(opts.Settings, Host{}, opts.Agent, minLevel, askedSecrets, opts.Expose)
	sshKeys, err := MergeSSHKeyLayers(opts.Settings.Sandbox.SSHKeys, nil, opts.SSHKeys)
	if err != nil {
		return PlaceRequest{}, err
	}
	allSecrets := append(append([]string(nil), secretNames...), sshKeys...)

	return PlaceRequest{
		Settings:     opts.Settings,
		Agent:        opts.Agent,
		MemoryPinned: opts.HasMemory,
		MemoryAuto:   memAuto,
		CPUsPinned:   opts.HasCPUs,
		ImagePinned:  imgPinned,
		Need: api.Need{
			Memory:   mem,
			CPUs:     cpus,
			Disk:     disk,
			Arch:     spec.Arch,
			MinLevel: minLevel,
			Image:    img,
		},
		Features:    spec.Features,
		AllowShared: spec.AllowShared,
		Secrets:     allSecrets,
		AllowWake:   opts.AllowWake,
	}, nil
}

// PlaceDryRunResult is the evaluated pool ranking, rejections and drift
// warnings produced by EvaluatePlaceDryRun without waking or starting anything.
type PlaceDryRunResult struct {
	Ranked   []Candidate
	Rejected []Candidate
	Warnings []string
}

// EvaluatePlaceDryRun runs the dry-run placement pipeline (pool selection,
// facts fetch, in-flight reservation load, candidate filtering and ranking)
// using st for placement cache reads.
func EvaluatePlaceDryRun(
	ctx context.Context,
	st *Store,
	hosts []Host,
	req PlaceRequest,
	fetchFacts func(context.Context, []Host, time.Duration) map[string]FactsResult,
) PlaceDryRunResult {
	store := st
	if store == nil {
		store = req.Store
	}
	if store == nil {
		store = storeFromContext(ctx)
	}
	if st != nil || (req.Store != nil && explicitStoreFromContext(ctx) == nil) {
		ctx = WithStore(ctx, store)
	}
	if req.Store == nil {
		req.Store = store
	}
	if req.Now.IsZero() {
		req.Now = store.now()
	}
	if fetchFacts == nil {
		fetchFacts = FetchFacts
	}
	pool, excluded := SelectPool(hosts, req)
	var fetched map[string]FactsResult
	if len(pool) > 0 {
		fetched = fetchFacts(ctx, pool, DefaultFactsDeadline)
	}
	recent, _ := store.LoadPlacements(ctx)
	cands := BuildCandidates(pool, fetched)
	passed, rej := Filter(cands, req.Need, req, recent)
	var warnings []string
	for _, r := range rej {
		if r.Warning != "" {
			warnings = append(warnings, r.Warning)
		}
	}
	allRejected := append(append([]Candidate(nil), excluded...), rej...)
	ranked := Rank(passed, req.Settings, req.Need, recent, req.Now)
	return PlaceDryRunResult{
		Ranked:   ranked,
		Rejected: allRejected,
		Warnings: warnings,
	}
}
