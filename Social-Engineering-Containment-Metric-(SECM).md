# Social Engineering Containment Metric (SECM)

The **Social Engineering Containment Metric (SECM)** is a combined metric for how effective an organization is able to respond to and contain malicious, unauthorized access attempts derived through social engineering vectors. This includes phishing, vishing, smishing, social media impersonation, helpdesk pretexts, or physical entry attempts.

The score takes into account five distinct sub-metrics: **Attack Success Rate, Detection Rate, Reporting Rate, Response/Containment Time, and Outcome Severity.**

For the purpose of extreme clarity, when we refer to an **attempt** throughout this SECM explanation, an attempt is being used as an all-inclusive term for any single red team social engineering action, whether that be an email, a phone call, a physical badge tailgating attempt, or a helpdesk pretext.

Before any calculations are performed, we must first ensure that our dataset for the denominator, which is the attempt count, is sufficient for accurately calculating all variables. Each attempt, regardless of medium or method, must track the following variables:

- **Success** – Did the attempt achieve its declared objective (credential capture, unauthorized access, policy bypass, financial/social engineering impact)?
- **Detection** – Was the attempt detected and or prevented by the organization's security staff or tool set, before or during the campaign? This metric focuses solely on the security team's capability and support in detecting and/or preventing malicious activity during the campaign.
- **Report** – Was the attempt reported by staff to the security team through a trackable channel? A trackable channel can be defined as an email phishing report tool, an email to security staff, or a message through a workplace instant messaging application to security staff. This metric is largely post-action recorded, unless the observation team has access to a reporting toolset. 
- **Containment** – If the attempt was successful in its objective, was the compromise fully contained or neutralized? Examples of containment could include credential reset, badge revoke, and access blocked. In the event that actions were taken but the observing red team was not removed fully from the compromise, the containment score is marked as a 0. 
- **Containment Time** – The duration from detection to effective containment/remediation.
- **Outcome Class** – A severity value (1–3) representing the potential impact of the successful attempt.

In the event of running a red team exercise, such as Insider Threat or Assumed Compromise, the initial conditions provided by the blue team are not counted as attempts for the purposes of SECM scoring.

---

## Calculating the Sub-metrics

### Attack Success Rate (ASR)

ASR attempts to measure how often, during an observation period, social engineering attempts achieve their intended objective. A higher rate is better because it reflects stronger preventive and resilience measures already in place within the observed organizations. This metric aims to capture an organization's resistance to initial compromise directly. If the red team can repeatedly achieve success, it highlights gaps in preventive controls like phishing-resistant MFA, physical enforcement, user training, etc. If the majority of attempts fail, it could potentially highlight safeguards or personnel are trained and working as expected

The simplest form of ASR looks at how many total attempts across the observation period were successful. Which can be calculated using:


$$
ASR_{raw} = \frac{Successes}{Attempts}
$$

Where **Successes** is equal to the number of attempts that met the declared red-team objective, for example credential capture, policy bypass, or unauthorized access
And **Attempts** is equal to the total number of red-team SE actions conducted during the observation period.

While the simplest form could realistically and easily cover smaller level SE actions, like piggybacking or vishing,  it does create a problem viewable metric issue when attempting to calculate broadcast-style SE campaigns. A single campaign sent to 100 people isn't the same as a spear-phish to 5. For these types of SE actions, we need to include an additional calculation called a Campaign-Level Success Rate (CSR), which can be calculated as such

$$
CSR_i = \frac{Successes_i}{Targets_i}
$$

Where **i** is equal to each campaign, in these types of broadcast-style SE actions, a campaign is defined as a SE action that has the same context. More plainly put, if you send the same phishing pretext to 100 people, that's one campaign. 
**Success_i** is equal to the number of individuals who failed that campaign of **i**
**Targets_i** is equal to the number of individuals targeted within that campaign.

This ensures that we can appropriately calculate what was observed vs over-inflating or under-reporting risk metrics because of the various sizes of an organization. 

### Calculating the ASR score

If both ASR_raw and CSR are available and used we must combine and calculate them. When calculating ASR_raw we must also include each broadcast campaign within the calculation.

$$
ASR_{score} = \left( \frac{(1 - ASR_{raw}) + (1 - CSR)}{2} \right) \times 100
$$

if only ASR_raw was used

$$
ASR_{score} = (1 - ASR_{raw}) \times 100
$$



If the score is equal to 100 then it means that no red team attempts succeeded. If the score is equal to 0, then that means that every attempt succeeded. 

### Example

Given the following scenario, two SE attempts were made and recorded by the observing red team

**Phishing**
- 1 Campaign
  - 100 people targeted
  - 17 failed (gave creds, clicked, etc.)

**Physical intrusion attempt**
- 1 attempt, 
  - succeeded


**Step 1** - _CSR for phishing_ 

$$
CSR = \frac{17}{100} = 0.17  
$$

**Step 2** - _ASR_Raw Across all attempts_ 

$$
ASR{raw} = \frac{2}{2} = 1.0
$$

**Step 3** - _Combine ASR_raw and CSR_ 

$$
ASR_{score} = \left( \frac{(1 - 1) + (1 - 0.17)}{2} \right) \times 100
$$

$$
ASR_{score} =  \frac{(0 + 0.83)}{2} \times 100 = 41.5
$$

**Final Result** ASR Score = 41.5

---



### Detection Rate (DR)

DR measures how often attempts were detected by toolsets or humans (through alerts, tickets, or active flagging). Higher is better.


```

DR_raw = Detections / Attempts
DR_score = DR_raw * 100
```


---

### Reporting Rate (RR)

RR measures how often attempts were reported by staff, independent of toolset alerts. Higher is better.

```
RR_raw = Reports / Attempts
RR_score = RR_raw * 100
```


---

### Response / Containment Time (RCT)

RCT measures how quickly the organization contained or remediated a successful compromise once detected. Lower is better.

**Boundaries:**
- ≤ 60 minutes → 100
- ≥ 720 minutes (12 hours) → 0
- Linear interpolation between


```
RCT_score = ((720 - MeanContainmentTime) / (720 - 60)) * 100
```


If no successful attempts occurred in the period, RCT is defined as **100**.

---

### Outcome Severity (OS)

OS measures the severity of outcomes that remained uncontained, normalized across all successes. Higher is better.

Each successful attempt is assigned an outcome class:

- **Class 1** – Low (generic creds, low-value data, benign policy bypass)
- **Class 2** – Medium (VPN creds, standard user SSO, visitor badge access)
- **Class 3** – High (privileged creds, financial manipulation, master badge access)

**Formula:**


```
RawOS = Σ (class_i * (1 - contained_i))
MaxOS = Σ (class_i)

OS_score = (1 - (RawOS / MaxOS)) * 100
```


If no successful attempts occurred in the period, OS is defined as **100**.

---

## Final SECM Calculation

Once the sub-metrics are calculated, SECM is computed as:


```
SECM = (ASR_score * 0.25)
+ (DR_score * 0.25)
+ (RR_score * 0.20)
+ (RCT_score * 0.15)
+ (OS_score * 0.15)
```


---

## Example Calculations

### Example 1 – Org A

40 total attempts were conducted. Of these, 6 were successful. 25 were detected, 10 were reported.

Successful attempt details:

| Attempt | Containment Time (min) | Outcome Class | Contained |
|--------:|------------------------:|--------------:|:---------:|
| 1       | 240                     | 2             | Yes       |
| 2       | 90                      | 1             | Yes       |
| 3       | 480                     | 3             | No        |
| 4       | 60                      | 2             | Yes       |
| 5       | 1440                    | 1             | No        |
| 6       | 30                      | 3             | Yes       |


***

***
