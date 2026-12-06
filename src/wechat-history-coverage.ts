import { z } from 'zod';
import { record } from './wechat-api.js';

const historyReason = z.enum(['local_database_key_unavailable', 'local_database_key_mismatch',
  'local_database_unsupported_schema', 'local_database_partial', 'local_coverage_unknown',
  'scan_page_limit', 'scan_deadline', 'cursor_cycle', 'attachment_index_partial', 'snapshot_changed', 'snapshot_unverified', 'snapshot_row_changed',
  'continuation_unknown']);
export type HistoryReason = z.infer<typeof historyReason>;

const interval = z.strictObject({ from: z.string(), to: z.string() });
export const historyCoverageSchema = z.strictObject({
  pagination: z.enum(['more', 'exhausted', 'range_start_reached', 'cursor_cycle', 'unknown']),
  reasons: z.array(historyReason), pagesScanned: z.number().int().positive(),
  nextAction: z.enum(['continue_cursor', 'restart_query', 'inspect_local_history', 'none']),
  confirmedLocalRange: interval.nullable().describe('仅当从首页完整核对本次有权读取的本机快照时给出左闭右开区间。'),
  remoteSyncedThrough: z.null().describe('原生接口无法证明微信服务器同步到的消息时间。'),
  gapRanges: z.null().describe('原生数据库清单无法定位缺失记录的具体时间。'),
  listenedEventsAfter: z.number().int().nonnegative().optional()
    .describe('首页读取前的网关事件游标。已授权监听的会话可用 wechat_list_events 的 after 从这里增量补读。'),
});
export type HistoryCoverage = z.infer<typeof historyCoverageSchema>;

export function addNativeCoverage(reasons: Set<HistoryReason>, value: unknown) {
  const coverage = record(value);
  if (coverage.partial === false) return;
  if (coverage.partial !== true) {
    reasons.add('local_coverage_unknown');
    return;
  }
  let explained = false;
  for (const database of Array.isArray(coverage.databases) ? coverage.databases : []) {
    const { state } = record(database);
    if (state === 'key_unavailable' || state === 'key_mismatch' || state === 'unsupported_schema') {
      reasons.add(`local_database_${state}`);
      explained = true;
    }
  }
  if (!explained) reasons.add('local_database_partial');
}
