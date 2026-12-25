import { ALL_RULES } from '../core/rules.js';
import { TOOL_NAME, TOOL_URI, TOOL_VERSION } from '../core/sbom.js';
import { toPosixPath } from '../core/utils.js';

export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';

export function formatSarif(report, rules = ALL_RULES) {
  const evaluatedSet = new Set(report.rulesEvaluated || []);
  const driverRules = rules
    .filter((rule) => evaluatedSet.size === 0 || evaluatedSet.has(rule.id))
    .map((rule) => ({
      id: rule.id,
      name: rule.title.replace(/\s+/g, ''),
      shortDescription: { text: rule.title },
      fullDescription: { text: rule.description },
      helpUri: rule.helpUri || TOOL_URI,
      defaultConfiguration: {
        level: rule.defaultSeverity === 'error' ? 'error' : 'warning',
      },
      properties: {
        category: rule.category || 'supply-chain',
        tags: ['security', 'eu-cra', 'sbom', 'supply-chain', rule.category || 'policy'],
      },
    }));

  const ruleIndexById = new Map(driverRules.map((rule, idx) => [rule.id, idx]));

  const results = (report.findings || []).map((finding) => {
    const result = {
      ruleId: finding.ruleId,
      level: finding.severity === 'error' ? 'error' : 'warning',
      message: { text: finding.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: toPosixPath(finding.file || '.'),
              uriBaseId: '%SRCROOT%',
            },
            region: {
              startLine: Number.isInteger(finding.line) && finding.line > 0 ? finding.line : 1,
            },
          },
        },
      ],
    };

    if (ruleIndexById.has(finding.ruleId)) {
      result.ruleIndex = ruleIndexById.get(finding.ruleId);
    }

    if (finding.remediation || finding.component) {
      result.properties = {
        ...(finding.component ? { component: finding.component } : {}),
        ...(finding.remediation ? { remediation: finding.remediation } : {}),
      };
    }

    return result;
  });

  const sarif = {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: report.tool?.name || TOOL_NAME,
            version: report.tool?.version || TOOL_VERSION,
            informationUri: report.tool?.informationUri || TOOL_URI,
            rules: driverRules,
          },
        },
        properties: {
          craScore: report.craScore ?? 0,
          externalEgress: false,
          piiCollected: false,
          manifestSummarySha256: report.manifestSummarySha256 || '',
        },
        results,
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}
