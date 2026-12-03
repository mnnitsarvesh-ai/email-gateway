import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ATP_RISK_LEVELS,
  ATP_SEVERITIES,
  atpScoreOf,
  atpSeverityOfLevel,
  atpSeverityRank,
  atpSeveritySchema,
  maxAtpSeverity,
  maxRiskConfidence,
  RISK_CONFIDENCES,
  riskConfidenceRank,
  SECURITY_INCIDENT_SEVERITIES,
} from './index';

describe('ATP view of the risk score (step ATP-4 A1)', () => {
  it('lists four severities in ascending order, equal to the incident severities', () => {
    expect([...ATP_SEVERITIES]).toEqual(['low', 'medium', 'high', 'critical']);
    expect([...ATP_SEVERITIES]).toEqual([...SECURITY_INCIDENT_SEVERITIES]);
    expect(ATP_SEVERITIES.map(atpSeverityRank)).toEqual([0, 1, 2, 3]);
    expect(atpSeveritySchema.safeParse('none').success).toBe(false);
    expect(maxAtpSeverity('medium', 'high')).toBe('high');
    expect(maxAtpSeverity('critical', 'low')).toBe('critical');
  });

  it('floors the 0–1000 score to 0–100 and rejects anything else', () => {
    expect(atpScoreOf(0)).toBe(0);
    expect(atpScoreOf(9)).toBe(0);
    expect(atpScoreOf(299)).toBe(29);
    expect(atpScoreOf(300)).toBe(30);
    expect(atpScoreOf(755)).toBe(75);
    expect(atpScoreOf(1000)).toBe(100);
    for (const bad of [-1, 1001, 10.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => atpScoreOf(bad)).toThrow(RangeError);
    }
  });

  it('folds none and low onto low and keeps the other levels', () => {
    expect(ATP_RISK_LEVELS.map(atpSeverityOfLevel)).toEqual([
      'low',
      'low',
      'medium',
      'high',
      'critical',
    ]);
  });

  it('matches the brief bands with the ATP preset thresholds 100/300/500/750', () => {
    const level = (score: number) =>
      score >= 750
        ? 'critical'
        : score >= 500
          ? 'high'
          : score >= 300
            ? 'medium'
            : score >= 100
              ? 'low'
              : 'none';
    const band = (atp: number) =>
      atp >= 75 ? 'critical' : atp >= 50 ? 'high' : atp >= 30 ? 'medium' : 'low';
    for (let score = 0; score <= 1000; score += 1) {
      expect(atpSeverityOfLevel(level(score))).toBe(band(atpScoreOf(score)));
    }
  });

  it('orders risk confidences low < medium < high', () => {
    expect([...RISK_CONFIDENCES]).toEqual(['low', 'medium', 'high']);
    expect(RISK_CONFIDENCES.map(riskConfidenceRank)).toEqual([0, 1, 2]);
    expect(maxRiskConfidence('low', 'high')).toBe('high');
    expect(maxRiskConfidence('medium', 'low')).toBe('medium');
  });

  it('equals the Prisma enum AtpSeverity', () => {
    const schema = readFileSync(resolve(__dirname, '../../database/prisma/schema.prisma'), 'utf8');
    const match = /^enum AtpSeverity \{\n([\s\S]*?)^\}/m.exec(schema);
    expect(match).not.toBeNull();
    const values = match![1]!
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== '' && !line.startsWith('//'));
    expect(values).toEqual([...ATP_SEVERITIES]);
  });
});
