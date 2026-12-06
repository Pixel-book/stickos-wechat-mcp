import type { McpServer } from '@modelcontextprotocol/server';

// Only these service-defined codes can appear in the journal. Native and client
// errors can include user data, even when they look like ordinary identifiers.
const reportableErrors = new Set([
  'account_unverified', 'wechat_offline', 'wx_unavailable', 'wx_send_unavailable', 'invalid_native_result',
  'history_not_available', 'not_found', 'pagination_cursor_expired', 'invalid_archive_cursor',
  'native_profile_unavailable', 'native_profile_keys_unavailable', 'native_read_denied', 'invalid_pagination_cursor',
  'invalid_forwarded_cursor', 'invalid_document_cursor', 'result_too_large', 'archive_unavailable',
  'media_not_available', 'media_not_cached', 'media_lookup_unavailable', 'media_download_failed',
  'media_download_login_required', 'media_download_not_authorized', 'media_download_owner_approval_required',
  'media_download_rate_limited', 'media_download_unsupported', 'media_format_unsupported', 'media_too_large',
  'download_in_progress', 'sticker_resource_missing', 'sticker_decode_failed', 'unsafe_attachment',
  'insufficient_scope', 'owner_confirmation_required', 'recipient_not_allowed', 'send_authorization_revoked',
  'recipient_not_verified', 'conflicting_send_options', 'confirmation_unavailable', 'invalid_send_confirmation', 'draft_missing', 'direct_send_not_authorized',
  'send_rate_limited', 'send_outcome_unknown', 'send_rejected', 'idempotency_conflict', 'session_changed',
  'invalid_date_query', 'invalid_time_range', 'invalid_time_zone', 'invalid_unread_query', 'batch_limit',
  'not_a_quote', 'quote_not_available', 'not_forwarded', 'forwarded_not_available', 'operator_unavailable',
]);

export function auditedWechatRegistration(server: McpServer): McpServer['registerTool'] {
  // Both SDK overloads take the same three arguments. Keep the public overloads
  // (and schema inference) at call sites; forward both callback signatures as-is.
  return (...[name, config, handler]: Parameters<McpServer['registerTool']>) => {
    // The tool name comes from our registration, never from the incoming MCP request.
    const report = (reason: string) => console.warn(JSON.stringify({ event: 'wechat_tool_failure', tool: name, reason }));
    return server.registerTool(name, config, async (...args: Parameters<typeof handler>) => {
      let result;
      try {
        result = await handler(...args);
      } catch (error) {
        report('handler_exception');
        throw error;
      }
      if (result.isError === true) {
        const fields = result.structuredContent;
        const code = fields && typeof fields === 'object' && 'error' in fields ? fields.error : undefined;
        report(typeof code === 'string' && reportableErrors.has(code) ? code : 'other_tool_error');
      }
      return result;
    });
  };
}
