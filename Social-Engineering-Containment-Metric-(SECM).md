# Social Engineering Containment Metric (SECM)

The **Social Engineering Containment Metric (SECM)** is a combined metric for how effective an organization is able to respond to and contain malicious, unauthorized access attempts derived through social engineering vectors. This includes phishing, vishing, smishing, social media impersonation, helpdesk pretexts, or physical entry attempts.

The score takes into account five distinct sub-metrics: **Attack Success Rate, Detection Rate, Reporting Rate, Response/Containment Time, and Outcome Severity.**

Like many things in security, many words share overlapping definitions. For the purpose of extreme clarity, when we refer to an **attempt** throughout this SECM explanation, an attempt is being used as an all-inclusive term for any single red team social engineering action, whether that be an email, a phone call, a physical badge tailgating attempt, or a helpdesk pretext.

Before any calculations are performed, we must first ensure that our dataset for the denominator, which is the attempt count, is sufficient for accurately calculating all variables. Each attempt, regardless of medium or method, must track the following variables:

- **Success** – Did the attempt achieve its declared objective (credential capture, unauthorized access, policy bypass, financial/social engineering impact)?
- **Detection** – Was the attempt detected by the organization (via toolset, SOC, or staff flagging) before or during compromise?
- **Report** – Was the attempt reported by staff to security through approved channels?
- **Containment** – If successful, was the compromise neutralized (credential reset, ticket canceled, badge revoked, access blocked)?
- **Containment Time** – The duration from detection to effective containment/remediation.
- **Outcome Class** – A severity value (1–3) representing the potential impact of the successful attempt.

In the event of running a red team exercise such as Insider Threat or Assumed Compromise, the initial conditions provided by the blue team are not counted as attempts for the purposes of SECM scoring.

---

## Calculating the Sub-metrics

### Attack Success Rate (ASR)

ASR measures how often social engineering attempts achieve their intended objective. Lower is better.

```
ASR_raw = Successes / Attempts
ASR_score = (1 - ASR_raw) * 100
```


This ensures organizations with fewer successful compromises are rewarded.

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
