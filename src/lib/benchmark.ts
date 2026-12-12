import type {
  BenchmarkCauseEvaluation,
  BenchmarkResult,
  IncidentAnalysis,
  IncidentFixture,
} from '../types/incident.ts';

/**
 * Deterministically evaluates how many planted ground-truth root causes (Y of Z)
 * are surfaced by the LLM's confirmed causes and ranked root-cause hypotheses.
 *
 * Matching is intentionally transparent and explainable: each planted root cause
 * specifies technical concept terms, and a cause/hypothesis matches if its combined
 * title + explanation/summary + mechanism mentions at least `minimumTermMatches`
 * distinct terms.
 */
export function evaluateBenchmark(
  fixture: IncidentFixture,
  analysis: IncidentAnalysis
): BenchmarkResult {
  const candidates: Array<{
    title: string;
    confidence: BenchmarkCauseEvaluation['matchedConfidence'];
    haystack: string;
  }> = [
    ...(analysis.confirmedCauses ?? []).map((cc) => ({
      title: `[Confirmed] ${cc.title}`,
      confidence: 'high' as const,
      haystack: [cc.title, cc.explanation, cc.affectedComponent, ...cc.directEvidence]
        .join(' ')
        .toLowerCase(),
    })),
    ...analysis.rootCauses.map((h) => ({
      title: h.title,
      confidence: h.confidence,
      haystack: [
        h.title,
        h.summary,
        h.mechanism,
        h.affectedComponent,
        ...h.supportingEvidence,
      ]
        .join(' ')
        .toLowerCase(),
    })),
  ];

  const evaluations: BenchmarkCauseEvaluation[] = fixture.plantedRootCauses.map(
    (planted) => {
      let bestMatch: {
        title: string;
        confidence: BenchmarkCauseEvaluation['matchedConfidence'];
        terms: string[];
      } | null = null;

      for (const candidate of candidates) {
        const matchedTerms = planted.matchTerms.filter((term) =>
          candidate.haystack.includes(term.toLowerCase())
        );

        if (
          matchedTerms.length >= planted.minimumTermMatches &&
          (!bestMatch || matchedTerms.length > bestMatch.terms.length)
        ) {
          bestMatch = {
            title: candidate.title,
            confidence: candidate.confidence,
            terms: matchedTerms,
          };
        }
      }

      return {
        planted,
        detected: bestMatch !== null,
        matchedHypothesisTitle: bestMatch?.title ?? null,
        matchedConfidence: bestMatch?.confidence ?? null,
        matchedTerms: bestMatch?.terms ?? [],
      };
    }
  );

  const detectedCount = evaluations.filter((e) => e.detected).length;
  const totalPlanted = evaluations.length;
  const recallPct =
    totalPlanted > 0 ? Math.round((detectedCount / totalPlanted) * 100) : 0;

  return {
    fixtureId: fixture.id,
    fixtureName: fixture.name,
    detectedCount,
    totalPlanted,
    recallPct,
    evaluations,
  };
}
