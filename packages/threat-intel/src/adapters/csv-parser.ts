/**
 * A bounded RFC 4180 streaming CSV parser (step ATP-1 TI10; no third-party parser, §7). Text is
 * pushed in chunks; complete records come out. Records end at LF or CRLF outside quotes; a field
 * is quoted when it starts with the quote character, `""` inside a quoted field is one quote.
 * Bounds: a record longer than `maxRecordChars` or with more than `maxFields` fields is reported
 * once as `too_long` and skipped to its end (quote state is still tracked, so a quoted newline
 * never splits it); a quote inside an unquoted field or text after a closing quote makes the
 * record `malformed`; an unterminated quote at the end is `malformed`.
 */

export type CsvRecord = { fields: string[] } | { error: 'too_long' | 'malformed' };

export interface CsvParserOptions {
  delimiter: string;
  quote: string;
  /** Characters of one record (default 4 096). */
  maxRecordChars?: number;
  /** Fields of one record (default 64). */
  maxFields?: number;
}

type State =
  'field_start' | 'unquoted' | 'quoted' | 'quote_in_quoted' | 'skip_unquoted' | 'skip_quoted';

export class CsvParser {
  private readonly delimiter: string;
  private readonly quote: string;
  private readonly maxRecordChars: number;
  private readonly maxFields: number;
  private state: State = 'field_start';
  private field = '';
  private fields: string[] = [];
  private recordChars = 0;
  private error: 'too_long' | 'malformed' | null = null;
  private pendingCr = false;
  private recordStarted = false;
  /** A quoted field started in this record (so `""` alone is a record, a blank line is not). */
  private sawQuote = false;

  constructor(options: CsvParserOptions) {
    if (options.delimiter.length !== 1 || options.quote.length !== 1) {
      throw new Error('CSV delimiter and quote must be single characters');
    }
    if (options.delimiter === options.quote) throw new Error('CSV delimiter and quote must differ');
    this.delimiter = options.delimiter;
    this.quote = options.quote;
    this.maxRecordChars = options.maxRecordChars ?? 4096;
    this.maxFields = options.maxFields ?? 64;
  }

  /** Parses a chunk of text; returns the records it completed. */
  push(text: string): CsvRecord[] {
    const out: CsvRecord[] = [];
    for (let i = 0; i < text.length; i += 1) {
      const c = text[i] as string;
      if (this.pendingCr) {
        this.pendingCr = false;
        if (c === '\n') continue; // CRLF: the record already ended at CR.
      }
      this.step(c, out);
    }
    return out;
  }

  /** Ends the input; returns the last record (if any). */
  end(): CsvRecord[] {
    const out: CsvRecord[] = [];
    if (this.state === 'quoted' || this.state === 'skip_quoted') {
      if (!this.error) this.error = 'malformed';
      this.endRecord(out);
    } else if (this.recordStarted || this.field.length > 0 || this.fields.length > 0) {
      this.endRecord(out);
    }
    return out;
  }

  private step(c: string, out: CsvRecord[]): void {
    const newline = c === '\n' || c === '\r';
    switch (this.state) {
      case 'skip_unquoted':
        if (c === this.quote) this.state = 'skip_quoted';
        else if (newline) this.endLine(c, out);
        return;
      case 'skip_quoted':
        if (c === this.quote) this.state = 'skip_unquoted';
        return;
      case 'quoted':
        if (c === this.quote) this.state = 'quote_in_quoted';
        else this.append(c);
        return;
      case 'quote_in_quoted':
        if (c === this.quote) {
          this.append(c);
          this.state = 'quoted';
        } else if (c === this.delimiter) {
          this.endField();
        } else if (newline) {
          this.endLine(c, out);
        } else {
          this.fail('malformed');
          this.state = 'skip_unquoted';
        }
        return;
      case 'field_start':
        this.recordStarted = true;
        if (c === this.quote) {
          this.state = 'quoted';
          this.sawQuote = true;
          this.count();
        } else if (c === this.delimiter) {
          this.endField();
        } else if (newline) {
          this.endLine(c, out);
        } else {
          this.state = 'unquoted';
          this.append(c);
        }
        return;
      case 'unquoted':
        if (c === this.delimiter) this.endField();
        else if (newline) this.endLine(c, out);
        else if (c === this.quote) {
          this.fail('malformed');
          this.state = 'skip_unquoted';
        } else this.append(c);
        return;
    }
  }

  private count(): void {
    this.recordChars += 1;
    if (this.recordChars > this.maxRecordChars) this.fail('too_long');
  }

  private append(c: string): void {
    this.count();
    if (this.error) {
      this.state = this.state === 'quoted' ? 'skip_quoted' : 'skip_unquoted';
      return;
    }
    this.field += c;
  }

  private endField(): void {
    this.count();
    this.fields.push(this.field);
    this.field = '';
    if (this.fields.length >= this.maxFields) {
      this.fail('too_long');
      this.state = 'skip_unquoted';
      return;
    }
    this.state = 'field_start';
  }

  private endLine(c: string, out: CsvRecord[]): void {
    if (c === '\r') this.pendingCr = true;
    this.endRecord(out);
  }

  private endRecord(out: CsvRecord[]): void {
    if (this.error) {
      out.push({ error: this.error });
    } else {
      this.fields.push(this.field);
      // A blank line is no record.
      if (!(this.fields.length === 1 && this.fields[0] === '' && !this.sawQuote)) {
        out.push({ fields: this.fields });
      }
    }
    this.fields = [];
    this.field = '';
    this.recordChars = 0;
    this.error = null;
    this.recordStarted = false;
    this.sawQuote = false;
    this.state = 'field_start';
  }

  private fail(error: 'too_long' | 'malformed'): void {
    if (!this.error) this.error = error;
    this.field = '';
  }
}
