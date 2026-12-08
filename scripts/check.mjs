import { spawnSync } from 'node:child_process'
import path from 'node:path'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const tests = [
  'test_call_quality',
  'test_github_updates',
  'test_reported_regressions',
  'test_file_offer_regressions',
  'test_call_playback',
  'test_media_crypto_worker',
  'test_messenger_quality',
  'test_local_messaging_api',
  'test_ocra_startup', 'test_startup_diagnostics', 'test_ocra_onboarding', 'test_native_session_pool', 'test_main_process_module_bootstrap', 'test_typed_ipc',
  'test_operation_authorization', 'test_typing_signal_scheduler', 'test_session_transport_selection', 'test_onion_media_event_contract', 'test_chat_delivery_and_media_backpressure', 'test_chat_expiry_visibility', 'test_call_active_media_lifecycle', 'test_filesystem_capabilities', 'test_message_safety',
  'test_transactional_state_store', 'test_transactional_power_loss',
  'test_transfer_interruption_boundaries', 'test_bonded_file_transfer',
  'test_recovery_kit', 'test_conversation_security_policies', 'test_compromise_mode',
  'test_volatile_history', 'test_identity_transparency', 'test_transparency_gossip_singleflight', 'test_sandbox_witness_pool', 'test_group_governance_byzantine',
  'test_bootstrap_abuse_resistance', 'test_canonical_cbor_differential',
  'test_loopback_processes', 'test_relay_adversarial', 'test_tor_control_safecookie',
  'test_tor_process_restart', 'test_tor_transient_status_paths', 'test_onion_publication_retry_contract', 'test_onion_session_gateway',
  'test_file_capability_toctou', 'test_property_schemas', 'test_structured_ipc_fuzzing',
  'test_reaction_unicode_contract', 'test_desktop_capture_contract', 'test_message_action_visibility_contract', 'test_transfer_queue_persistence_contract', 'test_transfer_queue_singleflight_contract', 'test_native_backend_error_attribution', 'test_media_file_delivery_contract', 'test_file_transfer_transport_regression', 'test_file_offer_timeout_and_retry_integrity', 'test_file_transfer_diagnostics', 'test_receiver_file_acceptance_and_export', 'test_transfer_completion_reliability', 'test_transfer_final_ack_recovery', 'test_transfer_performance_and_ipc_quota', 'test_clear_saved_connections'
]
const tasks = [
  ['scripts/generate_ipc_bindings.mjs', '--check'],
  ['scripts/generate_renderer_controller_scopes.mjs', '--check'],
  ...tests.map(name => [`scripts/${name}.mjs`])
]
for (const directory of ['electron', 'relay']) {
  for (const entry of fs.readdirSync(path.join(root, directory), { recursive: true })) {
    if (/\.(mjs|cjs)$/.test(entry)) tasks.unshift(['--check', path.join(directory, entry)])
  }
}
let completed = 0
for (const args of tasks) {
  const result = spawnSync(process.execPath, args, { cwd: root, env: process.env, encoding: 'utf8', timeout: 120000, maxBuffer: 8 * 1024 * 1024 })
  if (result.status !== 0 || result.error) {
    console.error(`FAILED: ${args.join(' ')}`)
    console.error(result.stdout, result.stderr, result.error?.message || '')
    process.exit(1)
  }
  completed++
  if (args[0] !== '--check') process.stdout.write(result.stdout)
}
console.log(`Ocra checks passed: ${completed} checks, including ${tests.length} test programs.`)
