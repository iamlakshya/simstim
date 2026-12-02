// Package schema re-exports the public contract types from the top-level schema
// package for internal callers and holds the internal release-baseline
// compatibility checker used by cmd/schemacheck.
package schema

import (
	"encoding/json"

	"github.com/google/jsonschema-go/jsonschema"

	pub "github.com/iamlakshya/simstim/schema"
)

// Schema versioning, stability tier, top-level shape and stdio API constants
// forwarded from the public schema package.
const (
	Version            = pub.Version
	Draft202012        = pub.Draft202012
	TierStable         = pub.TierStable
	TierExperimental   = pub.TierExperimental
	ShapeObject        = pub.ShapeObject
	ShapeArray         = pub.ShapeArray
	ShapeStream        = pub.ShapeStream
	ShapeArrayOrObject = pub.ShapeArrayOrObject
	ShapeArrayOrStream = pub.ShapeArrayOrStream
	StdioAPILevel      = pub.StdioAPILevel
	APILevel           = pub.APILevel
	StdioAPICompatible = pub.StdioAPICompatible
)

//nolint:revive // re-exported type aliases are documented in the public schema package
type (
	Tier                       = pub.Tier
	Entry                      = pub.Entry
	ErrorLine                  = pub.ErrorLine
	Error                      = pub.Error
	NeedsAnswerData            = pub.NeedsAnswerData
	WarningLine                = pub.WarningLine
	Warning                    = pub.Warning
	CountError                 = pub.CountError
	VersionResult              = pub.VersionResult
	SchemaCatalog              = pub.SchemaCatalog
	SchemaSummary              = pub.SchemaSummary
	SchemaBundle               = pub.SchemaBundle
	APIDiscoverResult          = pub.APIDiscoverResult
	APIDiscoverMethod          = pub.APIDiscoverMethod
	APIMethodParam             = pub.APIMethodParam
	APIProgressNotification    = pub.APIProgressNotification
	APIEventNotification       = pub.APIEventNotification
	APIEventClosedNotification = pub.APIEventClosedNotification
	APIHostListResult          = pub.APIHostListResult
	APISessionListResult       = pub.APISessionListResult
	APISessionPeekResult       = pub.APISessionPeekResult
	APIEventsWatchResult       = pub.APIEventsWatchResult
	APIEventsUnwatchResult     = pub.APIEventsUnwatchResult
	APIEmptyParams             = pub.APIEmptyParams
	APIHostRemoveParams        = pub.APIHostRemoveParams
	APISessionListParams       = pub.APISessionListParams
	APISessionAddressParams    = pub.APISessionAddressParams
	APISessionPeekParams       = pub.APISessionPeekParams
	APISessionStartParams      = pub.APISessionStartParams
	APISessionSendParams       = pub.APISessionSendParams
	APIEventsWatchParams       = pub.APIEventsWatchParams
	APIEventsUnwatchParams     = pub.APIEventsUnwatchParams
	APICancelRequestParams     = pub.APICancelRequestParams
	Wall                       = pub.Wall
	TokenUsage                 = pub.TokenUsage
	SessionUsage               = pub.SessionUsage
	Session                    = pub.Session
	SessionItem                = pub.SessionItem
	SessionEntry               = pub.SessionEntry
	HostSessions               = pub.HostSessions
	Port                       = pub.Port
	PortsResult                = pub.PortsResult
	Event                      = pub.Event
	PruneSession               = pub.PruneSession
	PruneHostResult            = pub.PruneHostResult
	ForkFailure                = pub.ForkFailure
	ForkResult                 = pub.ForkResult
	Checkpoint                 = pub.Checkpoint
	RewindList                 = pub.RewindList
	RewindResult               = pub.RewindResult
	Check                      = pub.Check
	Fix                        = pub.Fix
	DoctorResult               = pub.DoctorResult
	AgentCheck                 = pub.AgentCheck
	WallProbe                  = pub.WallProbe
	KVMProbe                   = pub.KVMProbe
	NitroProbe                 = pub.NitroProbe
	SandboxProbe               = pub.SandboxProbe
	KernelBug                  = pub.KernelBug
	HostInfo                   = pub.HostInfo
	HostDoctorResult           = pub.HostDoctorResult
	HostProvider               = pub.HostProvider
	HostMachine                = pub.HostMachine
	HostSandbox                = pub.HostSandbox
	HostNetwork                = pub.HostNetwork
	HostClassifier             = pub.HostClassifier
	HostLockSandbox            = pub.HostLockSandbox
	HostLockNetwork            = pub.HostLockNetwork
	HostLock                   = pub.HostLock
	HostPlace                  = pub.HostPlace
	HostPrepared               = pub.HostPrepared
	Host                       = pub.Host
	HostShow                   = pub.HostShow
	HostDefaultResult          = pub.HostDefaultResult
	RuntimeInstalledFile       = pub.RuntimeInstalledFile
	FeedInstallResult          = pub.FeedInstallResult
	HostUpgradeResult          = pub.HostUpgradeResult
	RestoreItem                = pub.RestoreItem
	HostRestoreResult          = pub.HostRestoreResult
	HostStatusResult           = pub.HostStatusResult
	HostAddResult              = pub.HostAddResult
	HostCreateResult           = pub.HostCreateResult
	HostRekeyResult            = pub.HostRekeyResult
	HostRmResult               = pub.HostRmResult
	HostSetChange              = pub.HostSetChange
	HostSetResult              = pub.HostSetResult
	HostStartResult            = pub.HostStartResult
	HostStopResult             = pub.HostStopResult
	HostAlertsSetResult        = pub.HostAlertsSetResult
	HostAlertsOffResult        = pub.HostAlertsOffResult
	AlertTestDelivery          = pub.AlertTestDelivery
	HostAlertsTestResult       = pub.HostAlertsTestResult
	PullDiffStat               = pub.PullDiffStat
	PullConversationResult     = pub.PullConversationResult
	PullResult                 = pub.PullResult
	CopyResult                 = pub.CopyResult
	RemovedSession             = pub.RemovedSession
	RemoveResult               = pub.RemoveResult
	RenameResult               = pub.RenameResult
	SSHConfigResult            = pub.SSHConfigResult
	AgentInstallResult         = pub.AgentInstallResult
	DebugStartResult           = pub.DebugStartResult
	DebugStopResult            = pub.DebugStopResult
	DebugSaveResult            = pub.DebugSaveResult
	DebugProfileResult         = pub.DebugProfileResult
	DebugBundleCount           = pub.DebugBundleCount
	DebugBundleFile            = pub.DebugBundleFile
	DebugBundleLeft            = pub.DebugBundleLeft
	DebugBundleResult          = pub.DebugBundleResult
	TerminalCapability         = pub.TerminalCapability
	DoctorTerminalResult       = pub.DoctorTerminalResult
	DoctorKeyEvent             = pub.DoctorKeyEvent
	ConfigPathResult           = pub.ConfigPathResult
	AlertsConfig               = pub.AlertsConfig
	AlertDestination           = pub.AlertDestination
	AlertLogEntry              = pub.AlertLogEntry
	HostAlertsResult           = pub.HostAlertsResult
	AlertLogItem               = pub.AlertLogItem
	AlertsInfo                 = pub.AlertsInfo
	AgentInline                = pub.AgentInline
	AgentSetup                 = pub.AgentSetup
	AgentSecretBinding         = pub.AgentSecretBinding
	AgentModelGateway          = pub.AgentModelGateway
	AgentModelGuard            = pub.AgentModelGuard
	AgentSubscriptionGateway   = pub.AgentSubscriptionGateway
	AgentReleasePlatform       = pub.AgentReleasePlatform
	AgentReleaseAsset          = pub.AgentReleaseAsset
	AgentRelease               = pub.AgentRelease
	AgentConversationMirror    = pub.AgentConversationMirror
	AgentSettingsMirror        = pub.AgentSettingsMirror
	Agent                      = pub.Agent
	KeymapEntry                = pub.KeymapEntry
	ConfigFile                 = pub.ConfigFile
	ConfigFinding              = pub.ConfigFinding
	ConfigCheckResult          = pub.ConfigCheckResult
	SecretSetResult            = pub.SecretSetResult
	ProviderJobHost            = pub.ProviderJobHost
	ProviderJob                = pub.ProviderJob
	AlertEventSession          = pub.AlertEventSession
	AlertEvent                 = pub.AlertEvent
	DrainState                 = pub.DrainState
	Health                     = pub.Health
	TailscalePath              = pub.TailscalePath
	LinkPath                   = pub.LinkPath
	LinkSamples                = pub.LinkSamples
	LinkSpeed                  = pub.LinkSpeed
	LinkVerdict                = pub.LinkVerdict
	HostTestResult             = pub.HostTestResult
	SessionLogEntry            = pub.SessionLogEntry
	PlaceNeed                  = pub.PlaceNeed
	PlaceCandidate             = pub.PlaceCandidate
	PlaceDryRun                = pub.PlaceDryRun
	PolicyRule                 = pub.PolicyRule
	LayerRule                  = pub.LayerRule
	LayerNetwork               = pub.LayerNetwork
	LayerClassifier            = pub.LayerClassifier
	LayerSandbox               = pub.LayerSandbox
	LayerLock                  = pub.LayerLock
	PolicyLayer                = pub.PolicyLayer
	MergedPolicy               = pub.MergedPolicy
	HeldRequest                = pub.HeldRequest
	PolicySnapshot             = pub.PolicySnapshot
	PolicyRuleResult           = pub.PolicyRuleResult
	PolicyRemoveResult         = pub.PolicyRemoveResult
	PolicyDecision             = pub.PolicyDecision
	PolicyDiff                 = pub.PolicyDiff
	PolicyPushUpdate           = pub.PolicyPushUpdate
	PolicyPushFailure          = pub.PolicyPushFailure
	PolicyApplyResult          = pub.PolicyApplyResult
	LockdownHostResult         = pub.LockdownHostResult
	PolicyLockdownResult       = pub.PolicyLockdownResult
	LearnedRule                = pub.LearnedRule
	PolicyLearnResult          = pub.PolicyLearnResult
	ImageRecord                = pub.ImageRecord
	ImageSaveFlagged           = pub.ImageSaveFlagged
	ImageSaveSkipped           = pub.ImageSaveSkipped
	ImageSaveResult            = pub.ImageSaveResult
	PolicyLogDetail            = pub.PolicyLogDetail
	PolicyLogEntry             = pub.PolicyLogEntry
	UpgradeHost                = pub.UpgradeHost
	UpgradeResult              = pub.UpgradeResult
)

// SchemaID returns the canonical "$id" URI for a named schema version.
func SchemaID(name string, version int) string { return pub.SchemaID(name, version) }

// Registry returns every registered schema entry in deterministic order.
func Registry() []Entry { return pub.Registry() }

// Names returns every registered schema name in registry order.
func Names() []string { return pub.Names() }

// Lookup finds a registered schema by name.
func Lookup(name string) (Entry, bool) { return pub.Lookup(name) }

// Catalog builds the structured schema catalog returned by `api schema --json`.
func Catalog() SchemaCatalog { return pub.Catalog() }

// Generate builds the Draft 2020-12 JSON Schema for the named registry entry.
func Generate(name string) (*jsonschema.Schema, error) { return pub.Generate(name) }

// GenerateAll builds Draft 2020-12 JSON Schemas for every registered entry.
func GenerateAll() (map[string]*jsonschema.Schema, error) { return pub.GenerateAll() }

// Marshal encodes s as indented JSON with a trailing newline.
func Marshal(s *jsonschema.Schema) ([]byte, error) { return pub.Marshal(s) }

// Validate validates a single JSON object document against the named schema.
func Validate(name string, raw []byte) error { return pub.Validate(name, raw) }

// ValidateCLIOutput validates a CLI --json payload against the named schema.
func ValidateCLIOutput(name string, raw []byte) error { return pub.ValidateCLIOutput(name, raw) }

// IsFalseSchema reports whether s is the JSON Schema boolean false schema.
func IsFalseSchema(s *jsonschema.Schema) bool { return pub.IsFalseSchema(s) }

// LookupLocalRef resolves a local RFC 6901 JSON Pointer $ref under #/$defs/ or
// #/definitions/ against root.
func LookupLocalRef(root *jsonschema.Schema, ref string) *jsonschema.Schema {
	return pub.LookupLocalRef(root, ref)
}

// CanonicalJSONRPCID normalises a raw JSON-RPC 2.0 request ID into a stable
// map key.
func CanonicalJSONRPCID(raw json.RawMessage) (string, bool) {
	return pub.CanonicalJSONRPCID(raw)
}

// APIMethodParamsFor derives discovery parameter metadata directly from T.
func APIMethodParamsFor[T any]() []APIMethodParam { return pub.APIMethodParamsFor[T]() }

// APIMethodParamsForErr derives discovery parameter metadata directly from T,
// returning an error if schema inference fails.
func APIMethodParamsForErr[T any]() ([]APIMethodParam, error) {
	return pub.APIMethodParamsForErr[T]()
}
