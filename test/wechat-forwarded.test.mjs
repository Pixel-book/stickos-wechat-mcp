import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { parseForwardedSummary, forwardedPreview } from '../dist/wechat-forwarded.js';

const summary = (await readFile(new URL('../ops/wechat-forwarded-sample.txt', import.meta.url), 'utf8')).trimEnd();

test('forwarded summaries distinguish real display text, attachment hints and unavailable records', () => {
  const parsed = parseForwardedSummary(summary);
  assert.equal(parsed.state, 'native_summary');
  assert.equal(parsed.title, '合成班群记录');
  assert.equal(parsed.embeddedMediaAvailable, false);
  assert.deepEqual(parsed.items.map(item => [item.position, item.parentPosition, item.kind]), [
    [1, null, 'forwarded'], [2, 1, 'preview'], [3, 1, 'attachment_hint'], [4, 1, 'attachment_hint'],
    [5, null, 'forwarded'], [6, 5, 'unavailable'], [7, null, 'preview'], [8, null, 'preview'],
  ]);
  assert.deepEqual(parsed.items[2].attachment, { kindHint: 'image', availability: 'unavailable', reason: 'native_summary_no_asset_id' });
  assert.equal(parsed.items[3].attachment.kindHint, 'unknown');
  assert.equal(parsed.items[5].reason, 'native_nested_unavailable');
  assert.equal(parsed.items[6].text, '课堂通知.pdf');
  assert.equal(parsed.items[6].attachment, undefined);
  assert.doesNotMatch(JSON.stringify(parsed), /"(?:messageId|assetId|senderId|url)":/u);

  const preview = forwardedPreview(summary);
  assert.equal(preview.entries[0].entries[0].senderLabel, '测试同学');
  assert.equal(preview.entries[0].entries[0].text, '周五交练习册');
  assert.equal(preview.entries[1].entries[0].reason, 'native_nested_unavailable');
});

test('forwarded summaries keep parent positions through the native depth limit without treating loose indentation as nesting', () => {
  const nesting = Array.from({ length: 5 }, (_, depth) => '  '.repeat(depth) + '[Chat History] 第' + depth + '层');
  const body = ['[Chat History] 测试', ...nesting, '          [Nested chat history omitted: depth limit]',
    '跟进事项', '  非结构换行', '附件提示：[Photo]、真实文件名、https://example.org/test', '[Chat History truncated]'].join('\n');
  const parsed = parseForwardedSummary(body);
  assert.deepEqual(parsed.items.slice(0, 6).map(item => item.parentPosition), [null, 1, 2, 3, 4, 5]);
  assert.equal(parsed.items[5].reason, 'native_nested_depth_limit');
  assert.equal(parsed.items[7].parentPosition, null);
  assert.equal(parsed.items[8].kind, 'preview');
  assert.equal(parsed.items[8].url, undefined);
  assert.equal(parsed.items.length, 9);
  assert.equal(parsed.truncated, true);
  assert.deepEqual(parsed.limits, ['native_summary_truncated']);
});

test('forwarded preview limits are distinct from native omissions and preserve long lines on direct read', () => {
  const long = '阅读材料 '.repeat(500);
  const rows = Array.from({ length: 150 }, (_, index) => '仅用于验收的第 ' + (index + 1) + ' 行');
  const input = ['[Chat History] 合成测试', long, ...rows].join('\n');
  const preview = forwardedPreview(input);
  assert.equal(preview.entries.length, 100);
  assert.equal(preview.entries[0].text.length, 2048);
  assert.deepEqual(preview.limits, ['preview_entry_limit', 'preview_line_limit']);
  const page = parseForwardedSummary(input);
  assert.equal(page.truncated, false);
  assert.equal(page.items[0].text, long.trim());
  assert.equal(page.items.at(-1).text, rows.at(-1));

  assert.equal(parseForwardedSummary('[Chat History unavailable]').state, 'unavailable');
  assert.deepEqual(parseForwardedSummary('原生只提供标题\n[Chat History truncated]'), {
    state: 'title_only', title: '原生只提供标题', items: [], embeddedMediaAvailable: false,
    truncated: true, limits: ['native_summary_truncated'],
  });
  assert.deepEqual(parseForwardedSummary('字'.repeat(16_384), { retained: true }).limits, ['retained_summary_may_be_partial']);
});
