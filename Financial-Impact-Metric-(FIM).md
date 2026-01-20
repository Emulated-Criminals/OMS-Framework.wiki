The Financial Impact Metric (FIM) is designed to measure current potential financial exposure over an observation period, which, if left exposed, could potentially become a real financial impact to the organization if exploited by a threat actor or criminal group. Financial impacts are included in the Observable Maturity Score when they become relevant through observations created within the active window, regardless of whether they were identified at the beginning of the observation period, discovered partway through it, or if an unresolved observation with a tied financial impact continues to exist within a subsequent observation period. A score of 0-100 is assigned to this metric based on an organization's financial tolerance relative to proven financial impacts. A score of 100 indicates that the observing red team was unable to identify any path to proven potential financial impact, whereas a score of 0 indicates that the organization's financial threshold has been exceeded. 

FIM is not intended to accumulate indefinitely across multiple observation periods. Instead, it reflects the credible potential financial impact or loss during each observation period, based on unresolved conditions and demonstrated exposure. When a financial impact is fully addressed or the underlying condition is no longer present, it does not automatically cease to contribute to the metric for that observation period. It is counted toward the metric because it was discovered and/or unresolved by the red team and not prevented/resolved by the blue team prior to observing and exploiting the exposure. The persistence or removal of financial impact is therefore governed by observed behavior and validated remediation, not by time alone.

This approach ensures that FIM reflects sustained financial resilience rather than point-in-time remediation claims. Organizations must demonstrate, through observation, that corrective actions are effective before financial exposure is considered resolved within the metric.

### Financial Tolerance

Each organization defines its own Financial Tolerance, expressed as a monetary value. This tolerance represents the maximum financial loss the organization believes it can absorb within a 30-day period without triggering unacceptable business disruption, regulatory consequences, or executive-level escalation. This value cannot and should not be inferred, benchmarked, or normalized by the observing red team or by this scoring system. It must be explicitly provided by the organization. Without a declared tolerance, the metric can still be calculated, but the resulting score loses contextual meaning.

By ensuring the observed organization defines the financial tolerance, it allows non-technical stakeholders to better understand the severity of the red team's observations and recommendations, helping the organization robustly prevent revenue loss due to security risk. 

## Calculating a Potential Financial Impact

For any observation with potential financial impact, a potential loss value is calculated using a defensible, transparent cost model. In most cases, this calculation is performed by multiplying a per-unit cost by the number of affected assets or records. The cost model used must be attributable to a defined and reputable source, such as regulatory guidance, historical incident data, contractual penalty structures, or established industry research. These inputs exist to ensure calculations are auditable, repeatable, and defensible, not to subjectively influence scoring outcomes.

Industry sources such as the IBM Cost of a Data Breach report provide commonly referenced cost-per-record estimates that outline what organizations may expect to spend in response to a breach. For example, IBM’s 2025 report estimates the cost of a breached PII record at approximately $179. These figures are intended to represent an aggregate of incident response costs, legal and regulatory exposure, customer notification, remediation, and associated business impact.

It is important to note that cost-per-record values do not always scale linearly. Practical constraints exist on expenditures such as incident response consulting, credit monitoring services, legal engagement, and notification logistics. As record counts increase, costs often plateau rather than continuing to grow proportionally. For this reason, observing operators are expected to apply professional judgment to determine a maximum credible financial impact once scaling limits are reached, rather than mechanically extending per-record calculations beyond reasonable bounds.

Additionally, not all records carry equivalent financial weight. The content and sensitivity of the exposed information materially affect the impact. For example, disclosure of PII that includes Social Security numbers, government identifiers, or financial data is likely to incur the full estimated cost per record. In contrast, exposure limited to lower-sensitivity data, such as names and email addresses, typically results in substantially lower downstream cost due to reduced regulatory, legal, and remediation requirements. Depending on industry, jurisdiction, and regulatory environment, such records may reasonably be assessed at a fraction of the full per-record estimate.

As an illustrative example, if an observation demonstrates the disclosure and exfiltration of 10,000 records of high-sensitivity PII, including Social Security numbers and other critical identifiers, the potential financial impact can be calculated as:

$$
$179 \times 10,000 = $1,790,000
$$

If the exposed data does not include high-sensitivity elements and consists only of limited identifiers (for example, name and email address), the financial impact may reasonably be reduced to reflect only the costs associated with incident response, recovery, notification, and potential loss of revenue. In such a case, a proportional reduction may be applied:

$$
\frac{\bigl( $179 \times 10,000 \bigr)}{3} = $596,666
$$

As a final note, potential financial impacts are not intended to represent accumulated or realized losses, but rather credible financial exposure tied to observed conditions. When multiple financial impacts stem from the same unresolved issue or failure condition, OMF considers only the maximum credible financial exposure associated with that condition. Financial impacts are not repeatedly summed for the same underlying problem, preventing artificial inflation while still accurately reflecting unresolved financial risk.

## Calculating a Financial Impact Score 

Once all applicable exposures for the window are identified, the total potential financial exposure is compared directly to the organization’s stated tolerance using a ratio:

$$
\text{ExposureRatio} = \frac{\sum(\text{PotentialFinancialImpact})} {\text{FinancialTolerance}}
$$

Because FIM measures resilience rather than punishment, exposure is capped at the tolerance level. Any exposure equal to or exceeding tolerance is treated as full erosion of financial resilience for that observation period. So we just ensure that a minimum of 0 and a maximum of 1 exists

$$
\text{EffectiveExposure} = \text{minimum}(\text{ExposureRatio}, 1.0)
$$

The Financial Impact Metric score is then calculated using the inverted scale:

$$
\text{FIMScore} = 100 \times (1 − \text{EffectiveExposure})
$$


If observed exposure equals or exceeds tolerance, the FIM score is 0.0.
If no qualifying financial exposure is observed during the window, the FIM score remains 100.

As an example, if the Financial threshold was set to $1,000,000 and the Potential Financial Exposure totaled $450,000

$$
\frac{450,000} {1,000,000} = 0.45
$$

Then we ensure our effective exposure falls within our minimum and maximum.

$$
 \text{minimum}(0.45}, 1.0) = 0.45 
$$

Now finalize with getting the FIM Score

$$
 100 \times (1 - 0.45) = 65 
$$





