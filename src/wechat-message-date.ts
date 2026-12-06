import { Temporal } from '@js-temporal/polyfill';

export interface MessageDay {
  date: string;
  timeZone: string;
  startsAt?: number;
  endsAt?: number;
  includes(timestamp: number): boolean;
}

export function resolveMessageDay(value: string, timeZone: string, now: number): MessageDay | undefined {
  let formatter: Intl.DateTimeFormat;
  try {
    formatter = new Intl.DateTimeFormat('en-CA', { timeZone, calendar: 'iso8601', numberingSystem: 'latn',
      era: 'short', year: 'numeric', month: '2-digit', day: '2-digit' });
  } catch (error) {
    if (error instanceof RangeError) return;
    throw error;
  }
  const dateAt = (timestamp: number) => {
    const parts = formatter.formatToParts(timestamp);
    const year = Number(parts.find(part => part.type === 'year')?.value);
    const isoYear = parts.some(part => part.type === 'era' && part.value === 'BC') ? 1 - year : year;
    const month = parts.find(part => part.type === 'month')?.value;
    const day = parts.find(part => part.type === 'day')?.value;
    return `${String(isoYear).padStart(4, '0')}-${month}-${day}`;
  };
  const date = value === 'today' ? dateAt(now) : value;
  const canonicalZone = formatter.resolvedOptions().timeZone;
  const plain = Temporal.PlainDate.from(date);
  const first = plain.toZonedDateTime(canonicalZone).epochMilliseconds;
  return { date, timeZone: canonicalZone, startsAt: dateAt(first) === date ? first : undefined,
    endsAt: plain.add({ days: 1 }).toZonedDateTime(canonicalZone).epochMilliseconds,
    includes: timestamp => Number.isFinite(timestamp) && dateAt(timestamp) === date };
}
