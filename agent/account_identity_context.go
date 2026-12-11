package agent

import "obsidra/account"

// testAccountIdentityBlock states the task's test-account identity mode in the agent's
// system prompt.
//
// The per-task opt-in used to be readable only from inside obsidra_test_account's own
// plan/list output, so a task created with the researcher alias told the planner and the
// workers nothing. Live task 1940 was created with account_identity=researcher_alias and
// family=hackerone, ran 16 worker intents, and called the account tool zero times: the
// planner reasoned about missing "credentials from HackerOne" without ever being told the
// task had an alias identity, and no worker had a reason to open the tool that would have
// revealed it. The opt-in could change what an account looks like, but it could never
// cause one to be provisioned.
//
// The block is code-owned (never editable through agent_prompts), empty for the default
// mode so ordinary tasks pay nothing, and fails closed: an unreadable identity or family
// renders nothing rather than inventing a mode the store did not confirm.
func testAccountIdentityBlock(taskID int64) string {
	identityForTask := CurrentAccountIdentityForTask()
	if taskID <= 0 || identityForTask == nil {
		return ""
	}
	mode, err := identityForTask(taskID)
	if err != nil {
		return ""
	}
	normalized, err := account.NormalizeIdentity(mode)
	if err != nil || normalized != account.IdentityResearcherAlias {
		return ""
	}
	family := account.AliasFamilyHackerOne
	if aliasFamilyForTask := CurrentAccountAliasFamilyForTask(); aliasFamilyForTask != nil {
		if selected, ferr := aliasFamilyForTask(taskID); ferr == nil {
			if parsed, nerr := account.NormalizeAliasFamily(selected); nerr == nil {
				family = parsed
			}
		}
	}
	relay := ""
	if account.RelayRewritesRecipient(family) {
		// The Bugcrowd contract is the one an agent gets wrong unprompted: its forward bot
		// rewrites To:, so verification mail is matched on the alias in the subject. Without
		// this line a worker reads To: and reports the alias mailbox as broken.
		relay = " Delivery contract: this family's forward bot rewrites the recipient, so its " +
			"verification mail is matched on the alias in the subject — do not conclude the mail " +
			"is missing because the To: header is not the alias."
	}
	return "\n\n### Test-account identity for this task\n\n" +
		"The operator set this task's test-account identity to the researcher alias (" + family + "). " +
		"Any test account you provision with `obsidra_test_account` action=register or action=import " +
		"uses an address the server derives for this task automatically: do not pass " +
		"`researcher_alias_family` and never type the address yourself. When an intent needs an " +
		"authenticated user, provision the account instead of guessing credentials." + relay
}

// workerSystemForTask and plannerSystemForTask are the assembly seams that pair the role
// prompt with the per-task identity block. Keeping the pairing in one function means the
// block cannot be added for one agent and forgotten for the other.
func workerSystemForTask(taskID int64, proxyAddr, caCert, dataDir, runDir string) string {
	return workerSystem(proxyAddr, caCert, dataDir, runDir) + testAccountIdentityBlock(taskID)
}

func plannerSystemForTask(taskID int64, goal, dataDir, workDir string) string {
	return plannerSystem(goal, dataDir, workDir) + testAccountIdentityBlock(taskID)
}
