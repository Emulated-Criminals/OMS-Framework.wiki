# Social Engineering Containment Metric (SECM)

The **Social Engineering Containment Metric (SECM)** is a combined metric for how effective an organization is able to respond to and contain malicious, unauthorized access attempts derived through social engineering vectors. This includes phishing, vishing, smishing, social media impersonation, helpdesk pretexts, or physical entry attempts.

The score takes into account five distinct sub-metrics: **Attack Success Rate, Detection Rate, Reporting Rate, Response/Containment Time, and Outcome Severity.**

For the purpose of extreme clarity, when we refer to an **attempt** throughout this SECM explanation, an attempt is being used as an all-inclusive term for any single red team social engineering action, whether that be an email, a phone call, a physical badge tailgating attempt, or a helpdesk pretext.

Before any calculations are performed, we must first ensure that our dataset for the denominator, which is the attempt count, is sufficient for accurately calculating all variables. Each attempt, regardless of medium or method, must track the following variables:

- **Success** – Did the attempt achieve its declared objective (credential capture, unauthorized access, policy bypass, financial/social engineering impact)?
- **Detection** – Was the attempt detected and or prevented by the organization's security staff or tool set, before or during the campaign? This metric focuses solely on the security team's capability and support in detecting and/or preventing malicious activity during the campaign.
- **Report** – Was the attempt reported by staff to the security team through a trackable channel? A trackable channel can be defined as an email phishing report tool, an email to security staff, or a message through a workplace instant messaging application to security staff. This metric is largely post-action recorded, unless the observation team has access to a reporting toolset. 
- **Containment** – Once the security staff are alerted of the attempt was the SE compromise path fully contained or neutralized? Examples of containment could include credential reset, badge revoke, and access blocked, and/or email removal.  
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

#### Example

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

The Detection Rate score attempts to measure how often SE attempts were detected by the security toolset and/or security personnel. This can be done through alerts or active flagging of potential malicious behavior. The purpose of this score is not to discern the differences between security tools and personnel, but instead to achieve an understanding of the greater security ecosystem maturity when it comes to active detection of potential malicious activity. 

Unlike our ASR score, the DR score does not distinguish between broadcast-style SE attempts and targeted SE attempts, treating them as one and the same. 

To calculate our DR score, we first calculate the raw score

$$
DR_{raw} = \frac{Detections}{Attempts}
$$

Detections are defined as non-target actions that would result in security staff knowledge of the campaign, meaning that in order to state that an attempt was detected, it must originate from either the security tool or team. If a user reports the activity to the security team, regardless of whether reported via software or socially, the report would not result in a successful detection. 


Once the DR_raw score is determined, we bring it to a 0/100 value by:

$$
DR_{score} = DR_{raw} \times 100
$$$


---

### Reporting Rate (RR)

The Reporting Rate sub-metric aims to measure how often employees themselves report suspected social engineering attempts through approved, recorded channels, regardless of whether the organization's security tools generated an alert. This sub-metric focuses on the human detection later, often defined as the ability of the staff to recognize and escalate suspicious activity. This sub-metric helps drive the conversation of a full-org security responsibility.

While many of the EC-OMS scores can be extrapolated to certain conversations, where low scores point to an obvious gap in the security ecosystem, scoring a low RR score does not necessarily mean employees or staff are the problem. 

A low RR score could indicate:
- A lack of security awareness from staff, meaning they don't recognize the attack
- A lack of knowledge from staff, meaning they recognize the malicious behavior, but are unsure of how to report it
- A broken process, meaning staff recognize and a report is made, but the report itself never reaches the security team or tools. 
 
In other words, the RR sub-metric attempts to highlight whether the last line of defense, a.k.a., the workforce, actively contributes to security visibility.  

The RR formula is straightforward:

First we calculate the raw score

$$
RR_{raw} = \frac{Reports}{Attempts}
$$

and then normalize to a 0-100 scale

$$
RR_{score} = RR_{raw} \times 100
$$

A higher number indicates a stronger workforce.

---

### Containment Time (CT)

The Containment Time sub-metric aims to measure how quickly the observed organization contained or remediated a successful compromise once detected. Similar to the Access Dwell Time sub-metric in CCM, we use this metric as a way to ensure the observed organization is able to beat the Mean-Time-To-Remediate(MTTR) SLA as defined by MITRE. Since SE campaigns are not category static, we must first determine what constitutes containment.

Because social engineering campaigns vary in form, containment must be defined in context:

- **Broadcast-style attempts** (e.g., phishing): Containment means removing or blocking all resources tied to the compromise path. Example: the phishing email is fully removed from inboxes, and the credential-harvest domain is added to a blocklist.  
- **Targeted attempts** (e.g., badge cloning, tailgating): Containment means directly mitigating the compromise. Example: revoking cloned badge access, identifying and removing the intruder, or escalating the incident to physical security staff.  

In cases where a particular SE attempt can not be realistically contained, like in the case of Vishing, the boundary score is given the maximum point value so as not to artificially hurt the organization when unique techniques are used. 

CT is a metric that inherently forces more purple team conversations during the observation period, as the sub-metric must be informed post-action. This also enables the observing red team to validate the containment. 

The boundaries we put in place for campaigns are based on the short-lived nature of SE campaigns

**Boundaries:**
- ≤ 60 minutes → 100
- ≥ 480 minutes (8 hours) → 0
- Linear interpolation between

To avoid ambiguity, we first must calculate the mean containment time across all successful, detected attempts:

$$
MeanContainmentTime = \frac{\sum_{i=1}^{n} CT_i}{n}
$$

Where:  
- $CT_i$ = the time (in minutes) it took to contain attempt *i*  
- $n$ = number of successful, detected attempts that required containment  

In cases where containment isn't feasible the CT_i value is 0

If $n = 0$, then no containment actions were required, and the CT score defaults to 10

To finally calculate our CT score we do the following 

$$
CT_{score} = \left( \frac{480 - MeanContainmentTime}{480 - 60} \right) \times 100
$$



If no successful attempts occurred in the period, RCT is defined as **100**.

---

### Outcome Severity (OS)

The Outcome Severity sub-metric attempts to measure the impact of successful social engineering compromises, normalized across all successes. While ASR tells us how often campaigns during the observation period succeeded, OS tells us how bad the outcomes were. 

This distinction matters because not all compromises are equal:
- If social engineering only produces **low-class access**, for example, generic user creds or visitor badges, then the real underlying issue is often broader hygiene problems such as patch management, segmentation, or privilege enforcement. In that case, improvement efforts may be better focused on closing those systemic weaknesses before treating SE as the primary threat.  
- If social engineering produces **high-class access**, for example, privileged credentials, financial manipulation, or master badges, then there is a likely critical exposure at the point of entry. In this case, SE could be directly handing adversaries high-value footholds, and defenses against SE itself must become the immediate priority.  

In other words, OS not only reflects how bad the compromises were, but also helps guide where to allocate security resources toward hardening the broader environment when SE yields low-level entry, or toward tightening SE defenses when SE yields privileged access.


Each successful attempt is assigned an outcome class based on the level of access or impact it directly achieved:

- **Class 1 – Low**: generic creds, low-value data, benign policy bypass, uncredentialed building access  
- **Class 2 – Medium**: VPN creds, standard user SSO, visitor badge access  
- **Class 3 – High**: privileged creds, financial manipulation, master badge access  

If access or impact escalates *after* the initial compromise, for example, privilege escalation from standard VPN creds to domain admin, that escalation is reflected in the **CCM score**, not in SECM. OS measures only the entry-point severity of social engineering.  

To calculate OS we first must calculate the raw severity:

$$
RawOS = \sum_{i=1}^{n} (class_i \times (1 - contained_i))
$$

Where:
- $class_i$ = severity class of attempt *i*  
- $contained_i$ = 1 if the attempt was fully contained, 0 if not  

Then, calculate the maximum possible severity possible:

$$
MaxOS = \sum_{i=1}^{n} class_i
$$

Finally, normalize to a 0–100 score:

$$
OS_{score} = \left(1 - \frac{RawOS}{MaxOS}\right) \times 100
$$

If no successful attempts occurred in the period, $OS_{score}$ is defined as **100**.  

---

**Interpretation:**  
- A high OS score means that high-severity compromises were effectively neutralized, leaving little residual impact.  
- A low OS score means that serious compromises remained uncontained, signaling a high risk to the organization.  

---

## Final SECM Calculation

Once the sub-metrics are calculated, SECM is computed as:

$$
SECM =  (ASR_{score} \times 0.25) + (DR_{score} \times 0.25) + (RR_{score} \times 0.20) + (CT_{score} \times 0.05) + (OS_{score} \times 0.20)
$$

---

## Example Calculations

### Example 1 – Org A

5 total attempts were conducted. Of these, 3 were broadcast-style attempts as phishing. 2 were targeted piggyback attempts. The org has an overall weak tool set and user awareness.

Phishing
Total Campaigns - 3 

Campaign A 
Targets - 100
Achieved -  3
Contained Time - 35 minutes from deployment
OS - Class 2 
Detected = Yes
Reported = Yes 30 users reported

Campaign B 
Targets - 500
Achieved - 63
Contained Time - 77 minutes from deployment
OS - Class 2
Detected = No
Reported = Yes 150 users reported


Campaign C
Targets - 5
Achieved - 1
Contained time - 2 days from deployment
OS - Class 2
Detected = No
Reported = No

Piggyback Attempt A
Successful - No
Detected = No
Reported = Yes

Piggyback Attempt B
Successful = Yes
Detected = No
Reported = Yes
OS - Class 1
Contained Time: 10 minutes

