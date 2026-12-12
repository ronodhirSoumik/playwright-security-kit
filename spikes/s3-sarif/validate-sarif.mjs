import fs from 'node:fs';
import path from 'node:path';
import Ajv from 'ajv';
import draft04Schema from 'ajv/lib/refs/json-schema-draft-04.json' with { type: 'json' };

const schemaUrl = 'https://json.schemastore.org/sarif-2.1.0.json';
const cachePath = path.resolve('spikes/s3-sarif/sarif-schema-2.1.0.json');

let schemaText;
if (fs.existsSync(cachePath)) {
  schemaText = fs.readFileSync(cachePath, 'utf8');
} else {
  const res = await fetch(schemaUrl);
  if (!res.ok) throw new Error(`Failed to fetch SARIF schema: ${res.status}`);
  schemaText = await res.text();
  fs.writeFileSync(cachePath, schemaText, 'utf8');
}

const schema = JSON.parse(schemaText);

const sampleSarif = {
  $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
  version: '2.1.0',
  runs: [
    {
      tool: {
        driver: {
          name: 'playwright-security-kit',
          version: '0.1.0',
          informationUri: 'https://github.com/ronodhirSoumik/playwright-security-kit',
          rules: [
            {
              id: 'PSA-AUTH-001',
              name: 'UnauthenticatedBoundaryBypass',
              shortDescription: { text: 'Authenticated endpoint accessible without credentials' },
              fullDescription: {
                text: 'Replaying a captured authenticated GET/HEAD request without credentials returned 200 with a matching response.',
              },
              helpUri: 'https://cwe.mitre.org/data/definitions/306.html',
              defaultConfiguration: { level: 'error' },
              properties: {
                tags: ['security', 'external/cwe/cwe-306'],
                'security-severity': '8.2',
                precision: 'high',
              },
            },
            {
              id: 'PSA-HDR-001',
              name: 'MissingContentSecurityPolicy',
              shortDescription: { text: 'Missing Content-Security-Policy header' },
              defaultConfiguration: { level: 'warning' },
              properties: {
                tags: ['security', 'external/cwe/cwe-693'],
                'security-severity': '5.0',
                precision: 'high',
              },
            },
          ],
        },
      },
      results: [
        {
          ruleId: 'PSA-AUTH-001',
          level: 'error',
          message: {
            text: 'GET /api/admin/users returned HTTP 200 without credentials (confidence: high).',
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: 'tests/admin.spec.ts',
                  uriBaseId: '%SRCROOT%',
                },
                region: {
                  startLine: 14,
                },
              },
              logicalLocations: [
                {
                  name: 'GET /api/admin/users',
                  fullyQualifiedName: 'GET http://localhost:3000/api/admin/users',
                  kind: 'endpoint',
                },
              ],
            },
          ],
          partialFingerprints: {
            'playwrightSecurityKit/v1': 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
          },
        },
      ],
      invocations: [
        {
          executionSuccessful: true,
        },
      ],
    },
  ],
};

const ajv = new Ajv({ schemaId: 'auto', allErrors: true, validateSchema: false });
ajv.addMetaSchema(draft04Schema);
const validate = ajv.compile(schema);
const valid = validate(sampleSarif);

if (!valid) {
  console.error('SARIF validation FAILED:', validate.errors);
  process.exit(1);
}

// Check GitHub Code Scanning & GitLab SAST extra requirements
const errors = [];
for (const run of sampleSarif.runs) {
  if (!run.tool?.driver?.rules?.length) errors.push('Missing tool.driver.rules');
  for (const r of run.tool.driver.rules) {
    if (!r.properties?.['security-severity']) errors.push(`Rule ${r.id} missing security-severity`);
  }
  for (const res of run.results) {
    const loc = res.locations?.[0]?.physicalLocation;
    if (!loc?.artifactLocation?.uri || !loc?.region?.startLine) {
      errors.push(`Result ${res.ruleId} missing physicalLocation uri/startLine`);
    }
    if (!res.partialFingerprints || Object.keys(res.partialFingerprints).length === 0) {
      errors.push(`Result ${res.ruleId} missing partialFingerprints`);
    }
  }
}

if (errors.length) {
  console.error('Platform checks FAILED:', errors);
  process.exit(1);
}

console.log('SARIF 2.1.0 schema validation PASSED! Platform checks (GitHub/GitLab requirements) PASSED!');
