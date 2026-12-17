import { describe, expect, it } from 'vitest';
import { defaultImageUsageFilter, imageUsageFilterSettled } from './imageUsageDefault';

describe('defaultImageUsageFilter', () => {
  it('shows every image when no cluster agent has reported', () => {
    expect(defaultImageUsageFilter({ stored: null, explicit: false, clusterCount: 0 })).toBe('all');
    expect(defaultImageUsageFilter({ stored: 'in-use-newer', explicit: false, clusterCount: 0 })).toBe('all');
    expect(defaultImageUsageFilter({ stored: 'in-use', explicit: false, clusterCount: 0 })).toBe('all');
  });

  it('shows every image until the agent list is known, so the view is not empty first', () => {
    expect(defaultImageUsageFilter({ stored: 'in-use-newer', explicit: false, clusterCount: null })).toBe('all');
  });

  it('uses in use + newer once an agent has reported and the user has not chosen', () => {
    expect(defaultImageUsageFilter({ stored: null, explicit: false, clusterCount: 2 })).toBe('in-use-newer');
    expect(defaultImageUsageFilter({ stored: 'in-use-newer', explicit: false, clusterCount: 1 })).toBe('in-use-newer');
  });

  it('keeps a choice the user made, including while no agent is linked', () => {
    expect(defaultImageUsageFilter({ stored: 'in-use', explicit: true, clusterCount: 0 })).toBe('in-use');
    expect(defaultImageUsageFilter({ stored: 'all', explicit: true, clusterCount: 3 })).toBe('all');
  });

  it('keeps all and not-in-use even when they were saved before choices were marked', () => {
    expect(defaultImageUsageFilter({ stored: 'all', explicit: false, clusterCount: 2 })).toBe('all');
    expect(defaultImageUsageFilter({ stored: 'not-in-use', explicit: false, clusterCount: 0 })).toBe('not-in-use');
  });
});

describe('imageUsageFilterSettled', () => {
  it('is not settled while the agent count can still switch the default', () => {
    expect(imageUsageFilterSettled({ stored: null, explicit: false, clusterCount: null })).toBe(false);
    expect(imageUsageFilterSettled({ stored: 'in-use-newer', explicit: false, clusterCount: null })).toBe(false);
  });

  it('is settled once the agent count is known', () => {
    expect(imageUsageFilterSettled({ stored: null, explicit: false, clusterCount: 0 })).toBe(true);
    expect(imageUsageFilterSettled({ stored: null, explicit: false, clusterCount: 2 })).toBe(true);
  });

  it('is settled right away when the agent count cannot change the filter', () => {
    expect(imageUsageFilterSettled({ stored: 'in-use', explicit: true, clusterCount: null })).toBe(true);
    expect(imageUsageFilterSettled({ stored: 'all', explicit: false, clusterCount: null })).toBe(true);
    expect(imageUsageFilterSettled({ stored: 'not-in-use', explicit: false, clusterCount: null })).toBe(true);
  });
});
