package agent

import (
	"context"
	"errors"
	"fmt"
)

// AbortCause names why an agent run's context was cancelled. Every cancellation
// site should attach one so the activity trace can report the real initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

// Causef builds a cause that includes runtime-specific detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	// Task-level execution context.
	AbortPausedByUser = cause("paused_by_user", "User paused the task",
		"The user paused the task through the task control API (POST /api/tasks/{id}/control, action=pause). This Planner/Worker run was cancelled deliberately; the running intent returns to frontier(open) and is claimed again to run from the start once the task resumes")
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", "Orchestrator Agent paused the task",
		"The orchestrator Agent called the pause_task tool to pause this task. This Planner/Worker run was cancelled deliberately; the running intent returns to frontier(open) and runs again after resuming")
	AbortTaskDeleted = cause("task_deleted", "Task was deleted",
		"The task is being deleted (DELETE /api/tasks/{id}); the deletion barrier cancelled this task's running Planner, Worker, and Main Agent, and this run's result will not be used again")
	AbortPausedOnReload = cause("paused_on_reload", "Backend restored paused state",
		"On startup the backend restored the task pause from the state persisted in the database. This run was cancelled; normally no Agent is running during the restore phase")
	AbortGoalMet = cause("goal_met", "Planner judged the goal achieved",
		"The Planner determined the task goal was achieved and set the task to done, then cancelled the Workers still running; those intents are marked stopped rather than failed")
	AbortSettleDrainTimeout = cause("settle_drain_timeout", "Settle drain grace ran out",
		"After the task reached timeout it waited for running Workers to wind down gracefully, but the 90-second drain grace was still not enough, so a hard cancel was issued; intents are marked exhausted and the facts and assets written during settling are kept")

	// Per-work context.
	AbortKilledByPlanner = cause("killed_by_planner", "Planner terminated this intent",
		"The Planner called kill_work to terminate this intent, usually because the direction drifted or it no longer had value. The worker was first given a short grace (kill notice injected as a live correction) to record what it had already found; it did not finish in time, so the run was cancelled and the intent is marked stopped and is not claimed again automatically")
	AbortWorkPausedByUser = cause("work_paused_by_user", "User paused this Worker intent",
		"The user paused the running Worker. This call was cancelled and the intent moved to paused; every intent, fact, vulnerability, and activity record already registered is kept, and the work restarts from the beginning after resuming")
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", "User deleted this Worker intent",
		"The user deleted the running Worker. This call was cancelled; after the Worker leaves the write section the server applies the delete mode the user chose - a soft delete only marks the intent deleted and keeps all output, while a hard delete cascades away the intent and the downstream nodes supported only by it")
	AbortWorkFinished = cause("work_finished", "Worker finished and released context",
		"The Worker finished normally and the engine released its context resources in detachWork. This is not a run interruption; if it shows up in an interruption message, the cancel and teardown events raced")
	AbortPausedRaceGuard = cause("paused_race_guard", "Refused new run while paused",
		"While the task is paused the engine refuses to hand out a new execution context, guarding against a race between claim and pause that would let a Worker keep starting; intents already claimed return to frontier")

	// Main Agent and standalone conversation contexts.
	AbortChatStoppedByUser = cause("chat_stopped_by_user", "User stopped this conversation turn",
		"The user clicked stop, deliberately aborting this Main Agent or conversation Agent run. Activity records already produced are kept and the next message can still be sent")
	AbortChatPausedWithTask = cause("chat_paused_with_task", "Task pause aborted the conversation",
		"When the user paused the task, the running Main Agent conversation was cancelled along with it. Activity records already produced are kept; this turn's messages are not replayed automatically after the task resumes")
	AbortChatTurnFinished = cause("chat_turn_finished", "Turn ended and released its context",
		"This conversation turn ended normally and the server is releasing that turn's context resources. This is not a run interruption; if it shows up in an interruption message, the cancel and teardown events raced")

	// Process-level and per-run hard backstop.
	AbortShutdown = cause("shutdown", "Backend process is shutting down",
		"The backend process received SIGINT or SIGTERM and is restarting, updating, or shutting down. Every running Agent is cancelled; intents still in running left over after the restart are reset to open and run again")
	AbortRunHardTimeout = cause("run_hard_timeout", "Single-run hard timeout backstop fired",
		"A single run exceeded the soft wall-clock budget plus the extra grace, meaning a model request or a tool did not return for a long time and the normal turn-boundary wrap-up could not run. Focus on the last tool call that had not returned before the interruption")
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "Upstream context hit its deadline",
			"The upstream context hit its deadline, but the party that set it attached no named cause through WithTimeoutCause: " + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "Canceller attached no named cause",
			"The upstream context was cancelled, but the canceller attached no named cause through context.WithCancelCause; register a cause in agent/cancelcause.go and wire it into that cancellation site", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
