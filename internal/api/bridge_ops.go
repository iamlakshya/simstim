package api

import "slices"

// Client-to-host bridge RPC operation names (decision 0066).
// Every bridge handler in internal/host and every bridge caller in
// internal/client uses these constants; BridgeOps is the single table
// describing each operation's feature gate, streaming mode, session scope and
// wire types.
const (
	// Core session and host operations.
	OpLs      = "ls"
	OpNew     = "new"
	OpDelete  = "delete"
	OpRename  = "rename"
	OpPeek    = "peek"
	OpSend    = "send"
	OpPorts   = "ports"
	OpFolders = "folders"
	OpRestore = "restore"
	OpDoctor  = "doctor"
	OpSetup   = "setup"

	// Alert configuration and log operations.
	OpAlertsGet  = "alerts.get"
	OpAlertsSet  = "alerts.set"
	OpAlertsTest = "alerts.test"
	OpAlertsLog  = "alerts.log"
	OpAlertsOff  = "alerts.off"

	// Host checks, session lifecycle, ports, policy and file staging operations.
	OpAgentsCheck    = "agents.check"
	OpDoctorFix      = "doctor.fix"
	OpResume         = "resume"
	OpStop           = "stop"
	OpPortGrant      = "port.grant"
	OpPortRevoke     = "port.revoke"
	OpPolicyLs       = "policy.ls"
	OpPolicyCheck    = "policy.check"
	OpPolicyAdd      = "policy.add"
	OpPolicyRm       = "policy.rm"
	OpPolicyRefuse   = "policy.refuse"
	OpPolicyReplace  = "policy.replace"
	OpPolicyLockdown = "policy.lockdown"
	OpHoldAnswer     = "hold.answer"
	OpPolicyLog      = "policy.log"
	OpLogs           = "logs"
	OpSessionStart   = "session.start"
	OpCopyApply      = "copy.apply"
	OpMirrorRefresh  = "mirror.refresh"
	OpPrune          = "prune"
	OpSessionFinish  = "session.finish"
	OpPulled         = "pulled"

	// Sandbox probe, runtime delivery, feed, spawn, repository and purge operations.
	OpSandboxProbe   = "sandbox.probe"
	OpArm            = "arm"
	OpRuntimeStatus  = "runtime.status"
	OpSandboxPrepare = "sandbox.prepare"
	OpRuntimeFetch   = "runtime.fetch"
	OpRuntimeInstall = "runtime.install"
	OpFeedInstall    = "feed.install"
	OpSpawn          = "spawn"
	OpRepoInfo       = "repo.info"
	OpHostPurge      = "host.purge"
	OpHostDrain      = "host.drain"
	OpFork           = "fork"
	OpCheckpoints    = "checkpoints"
	OpRewind         = "rewind"
	OpHostFacts      = "host.facts"

	// Debug mode and debug bundle operations (decision 0025).
	OpDebugStart   = "debug.start"
	OpDebugStop    = "debug.stop"
	OpDebugProfile = "debug.profile"
	OpDebugSave    = "debug.save"
	OpDebugCollect = "debug.collect"
	OpDebugRead    = "debug.read"

	// Session image and agents disk operations.
	OpImageLs           = "image.ls"
	OpImagePull         = "image.pull"
	OpImageRm           = "image.rm"
	OpImageSave         = "image.save"
	OpImageKeep         = "image.keep"
	OpImageDrop         = "image.drop"
	OpImageAgents       = "image.agents"
	OpImageAgentsEnsure = "image.agents.ensure"

	// Streaming operations that switch a dedicated bridge connection into raw
	// internal/link framing after TResponse (isolation spec 10.5).
	OpSFTP           = "sftp"
	OpSSHExec        = "ssh.exec"
	OpSSHOpen        = "ssh.open"
	OpPort           = "port"
	OpExec           = "exec"
	OpEventsWatch    = "events.watch"
	OpPolicyLogWatch = "policy.log.watch"
	OpLogsWatch      = "logs.watch"
)

// BridgeOpSpec describes one client-to-host bridge RPC operation (decision 0066).
// Args and Result hold zero values of the operation's JSON request and response
// types, or nil when the operation takes no arguments or returns no typed body.
type BridgeOpSpec struct {
	Op        string
	Feature   string // bridge hello feature advertising this op, or "" for core ops
	Streaming bool   // switches the connection to raw internal/link framing after TResponse
	SessionOp bool   // acts on a session, so a bridge inside a session refuses it
	Args      any
	Result    any
}

var bridgeOps = []BridgeOpSpec{
	// Core session and host operations.
	{Op: OpLs, Result: []SessionInfo(nil)},
	{Op: OpNew, Args: NewArgs{}, Result: SessionInfo{}},
	{Op: OpDelete, SessionOp: true, Args: DeleteArgs{}, Result: DeleteResult{}},
	{Op: OpRename, Feature: "rename", SessionOp: true, Args: RenameArgs{}, Result: RenameResult{}},
	{Op: OpPeek, Feature: "peek", SessionOp: true, Args: PeekArgs{}, Result: PeekResult{}},
	{Op: OpSend, Feature: "send", SessionOp: true, Args: SendArgs{}, Result: SendResult{}},
	{Op: OpPorts, Feature: "ports", SessionOp: true, Args: PortsArgs{}, Result: []Port(nil)},
	{Op: OpFolders, Feature: "folders", Args: FoldersArgs{}, Result: FoldersResult{}},
	{Op: OpRestore, Feature: "restore", SessionOp: true, Args: RestoreArgs{}, Result: []RestoreResult(nil)},
	{Op: OpDoctor, Result: HostInfo{}},
	{Op: OpSetup, Feature: "setup", Args: SetupArgs{}, Result: SetupResult{}},

	// Alert operations.
	{Op: OpAlertsGet, Feature: "alerts", Result: AlertsInfo{}},
	{Op: OpAlertsSet, Feature: "alerts", Args: AlertsSetArgs{}, Result: AlertsInfo{}},
	{Op: OpAlertsTest, Feature: "alerts", Args: AlertsTestArgs{}, Result: []AlertResult(nil)},
	{Op: OpAlertsLog, Feature: "alerts", Args: AlertsLogArgs{}, Result: []AlertLogEntry(nil)},
	{Op: OpAlertsOff, Feature: "alerts", Result: AlertsOffResult{}},

	// Host checks, lifecycle, ports, policy and file staging operations.
	{Op: OpAgentsCheck, Feature: "agents.check", Result: []AgentCheck(nil)},
	{Op: OpDoctorFix, Feature: "doctor.fix", Args: FixArgs{}, Result: []Fix(nil)},
	{Op: OpResume, Feature: "resume", SessionOp: true, Args: ResumeArgs{}, Result: ResumeResult{}},
	{Op: OpStop, Feature: "stop", SessionOp: true, Args: StopArgs{}, Result: StopResult{}},
	{Op: OpPortGrant, Feature: "port.grant", SessionOp: true, Args: PortGrantArgs{}, Result: PortGrantResult{}},
	{Op: OpPortRevoke, Feature: "port.grant", SessionOp: true, Args: PortGrantArgs{}, Result: PortRevokeResult{}},
	{Op: OpPolicyLs, Feature: FeaturePolicy, SessionOp: true, Args: PolicyListArgs{}, Result: PolicySnapshot{}},
	{Op: OpPolicyCheck, Feature: FeaturePolicyCheck, SessionOp: true, Args: PolicyCheckArgs{}, Result: PolicyDecision{}},
	{Op: OpPolicyAdd, Feature: FeaturePolicy, SessionOp: true, Args: PolicyAddArgs{}, Result: PolicyRuleResult{}},
	{Op: OpPolicyRm, Feature: FeaturePolicy, SessionOp: true, Args: PolicyRemoveArgs{}, Result: PolicySnapshot{}},
	{Op: OpPolicyRefuse, Feature: FeaturePolicy, SessionOp: true, Args: PolicyRefuseArgs{}, Result: PolicySnapshot{}},
	{Op: OpPolicyReplace, Feature: FeaturePolicyReplace, SessionOp: true, Args: PolicyReplaceArgs{}, Result: PolicyReplaceResult{}},
	{Op: OpPolicyLockdown, Feature: FeaturePolicyReplace, SessionOp: true, Args: PolicyLockdownArgs{}, Result: PolicyLockdownResult{}},
	{Op: OpHoldAnswer, Feature: FeaturePolicy, SessionOp: true, Args: HoldAnswerArgs{}, Result: PolicySnapshot{}},
	{Op: OpPolicyLog, Feature: FeaturePolicyLog, SessionOp: true, Args: PolicyLogArgs{}, Result: PolicyLogResult{}},
	{Op: OpLogs, Feature: FeatureLogs, SessionOp: true, Args: SessionLogsArgs{}, Result: SessionLogsResult{}},
	{Op: OpSessionStart, Feature: FeatureSeed, SessionOp: true, Args: SessionStartArgs{}, Result: SessionInfo{}},
	{Op: OpCopyApply, Feature: FeatureSeed, SessionOp: true, Args: CopyApplyArgs{}, Result: OKResult{}},
	{Op: OpMirrorRefresh, Feature: FeatureMirror, SessionOp: true, Args: MirrorRefreshArgs{}, Result: OKResult{}},
	{Op: OpPrune, Feature: FeatureEvents, SessionOp: true, Args: PruneArgs{}, Result: PruneResult{}},
	{Op: OpSessionFinish, Feature: FeatureEvents, SessionOp: true, Args: SessionFinishArgs{}, Result: SessionFinishResult{}},
	{Op: OpPulled, Feature: FeaturePulled, SessionOp: true, Args: PulledArgs{}, Result: OKResult{}},

	// Sandbox, runtime, feed, spawn, repository and purge operations.
	{Op: OpSandboxProbe, Feature: "sandbox", Args: SandboxProbeArgs{}, Result: CapProbe{}},
	{Op: OpSandboxPrepare, Feature: FeaturePrepare, SessionOp: true, Args: PrepareArgs{}, Result: PrepareResult{}},
	{Op: OpArm, Feature: "arm", SessionOp: true, Args: ArmArgs{}, Result: ArmResult{}},
	{Op: OpRuntimeStatus, Feature: "runtime", Args: RuntimeStatusArgs{}, Result: RuntimeStatusResult{}},
	{Op: OpRuntimeFetch, Feature: "runtime", Args: RuntimeFetchArgs{}, Result: RuntimeInstallResult{}},
	{Op: OpRuntimeInstall, Feature: "runtime", Args: RuntimeInstallArgs{}, Result: RuntimeInstallResult{}},
	{Op: OpFeedInstall, Feature: "feed", Args: FeedInstallArgs{}, Result: FeedInstallResult{}},
	{Op: OpSpawn, Feature: "spawn", SessionOp: true, Args: NewArgs{}, Result: SessionInfo{}},
	{Op: OpRepoInfo, Feature: FeaturePolicy, Args: RepoInfoArgs{}, Result: RepoInfo{}},
	{Op: OpHostPurge, Feature: FeaturePurge, SessionOp: true, Args: PurgeArgs{}, Result: PurgeResult{}},
	{Op: OpHostDrain, Feature: FeatureDrain, SessionOp: true, Args: DrainArgs{}, Result: DrainResult{}},
	{Op: OpFork, Feature: FeatureFork, SessionOp: true, Args: ForkArgs{}, Result: ForkResult{}},
	{Op: OpCheckpoints, Feature: FeatureRewind, SessionOp: true, Args: CheckpointsArgs{}, Result: CheckpointsResult{}},
	{Op: OpRewind, Feature: FeatureRewind, SessionOp: true, Args: RewindArgs{}, Result: RewindResult{}},
	{Op: OpHostFacts, Feature: FeatureFacts, Result: HostFacts{}},

	// Debug mode and bundle operations.
	{Op: OpDebugStart, Feature: FeatureDebug, SessionOp: true, Args: DebugStartArgs{}, Result: DebugState{}},
	{Op: OpDebugStop, Feature: FeatureDebug, SessionOp: true, Args: DebugStartArgs{}, Result: DebugState{}},
	{Op: OpDebugProfile, Feature: FeatureDebug, SessionOp: true, Args: DebugProfileArgs{}, Result: DebugFile{}},
	{Op: OpDebugSave, Feature: FeatureDebug, SessionOp: true, Args: DebugStartArgs{}, Result: DebugFile{}},
	{Op: OpDebugCollect, Feature: FeatureDebug, SessionOp: true, Args: DebugCollectArgs{}, Result: DebugCollected{}},
	{Op: OpDebugRead, Feature: FeatureDebug, SessionOp: true, Args: DebugReadArgs{}, Result: DebugChunk{}},

	// Session image and agents disk operations.
	{Op: OpImageLs, Feature: "images", Result: []ImageRecord(nil)},
	{Op: OpImagePull, Feature: "images", Args: ImagePullArgs{}, Result: ImageRecord{}},
	{Op: OpImageRm, Feature: "images", Args: ImageRemoveArgs{}, Result: ImageRecord{}},
	{Op: OpImageSave, Feature: FeatureImageSave, SessionOp: true, Args: ImageSaveArgs{}, Result: ImageSaveResult{}},
	{Op: OpImageKeep, Feature: FeatureImageSave, SessionOp: true, Args: ImageKeepArgs{}, Result: ImageRecord{}},
	{Op: OpImageDrop, Feature: FeatureImageSave, SessionOp: true, Args: ImageDropArgs{}, Result: OKResult{}},
	{Op: OpImageAgents, Feature: "images", Result: AgentsDiskRecord{}},
	{Op: OpImageAgentsEnsure, Feature: "images", Result: AgentsDiskRecord{}},

	// Streaming operations over internal/link.
	{Op: OpSFTP, Feature: FeatureSFTP, Streaming: true, SessionOp: true, Args: SessionStreamArgs{}},
	{Op: OpSSHExec, Feature: FeatureSSHExec, Streaming: true, SessionOp: true, Args: SSHExecStreamArgs{}},
	{Op: OpSSHOpen, Feature: FeatureSSHOpen, Streaming: true, SessionOp: true, Args: SessionStreamArgs{}},
	{Op: OpPort, Feature: "port.grant", Streaming: true, SessionOp: true, Args: PortStreamArgs{}},
	{Op: OpExec, Feature: "spawn", Streaming: true, SessionOp: true, Args: ExecArgs{}, Result: ExecResponse{}},
	{Op: OpEventsWatch, Feature: FeatureEvents, Streaming: true, SessionOp: true, Args: EventsWatchArgs{}},
	{Op: OpPolicyLogWatch, Feature: FeaturePolicyLog, Streaming: true, SessionOp: true, Args: PolicyLogArgs{}},
	{Op: OpLogsWatch, Feature: FeatureLogs, Streaming: true, SessionOp: true, Args: SessionLogsArgs{}},
}

var bridgeOpsByName = indexBridgeOps(bridgeOps)

func indexBridgeOps(ops []BridgeOpSpec) map[string]BridgeOpSpec {
	m := make(map[string]BridgeOpSpec, len(ops))
	for _, spec := range ops {
		m[spec.Op] = spec
	}
	return m
}

// BridgeOps returns a copy of every registered client-to-host bridge RPC
// operation in table order.
func BridgeOps() []BridgeOpSpec {
	return slices.Clone(bridgeOps)
}

// LookupBridgeOp reports the BridgeOpSpec for op, if registered.
func LookupBridgeOp(op string) (BridgeOpSpec, bool) {
	spec, ok := bridgeOpsByName[op]
	return spec, ok
}

// IsStreamingBridgeOp reports whether op switches its dedicated bridge
// connection into raw internal/link relay mode after TResponse.
func IsStreamingBridgeOp(op string) bool {
	spec, ok := bridgeOpsByName[op]
	return ok && spec.Streaming
}

// IsSessionBridgeOp reports whether op acts on a session and must be refused by
// a bridge running inside a session.
func IsSessionBridgeOp(op string) bool {
	spec, ok := bridgeOpsByName[op]
	return ok && spec.SessionOp
}
