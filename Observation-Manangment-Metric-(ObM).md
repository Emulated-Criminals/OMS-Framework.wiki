The Observation Management Metric condenses into one clear metric how effectively an organization manages, prioritizes, and resolves identified Observations over a given observed period. The calculation blends four evidence-based signals: exposure-specific risk volume, backlog density, inherent danger of Observations, and remediation speed. Each of these categories is normalized to a 0-100 scale and combined into a final score that is both transparent and defensible. 

## Observation Definition 
Before we break down the scoring system, we must first define what an Observation is. This framework defines **"Observations"** as an outline of an issue in that is, either: 
- Definition A: A systemic issue within an organization that impacts the overall integrity of the security program, risk-scored by the combined severity of its constituents.
- Definition B: A finding or vulnerability that, when explicitly proven to be vulnerable through exploitation, causes a direct impact on the integrity of the overarching security program. 

By defining Observations in this manner, we enable the grouping of related items, which in turn avoids the traditional overwhelming reports organizations sometimes receive from offensive security teams. Allowing security teams to focus on remediating the impact and context 

### **Examples**

Definition A: 
1) Say an organization has been observed to have a systemic issue with patch management, showcasing a high volume of out-of-date software or operating systems. While a vulnerability report or a traditional penetration test finding would state each of those individually, an Observation from this framework would categorically title the overarching risk as "Poor Patch Management Procedures appear to be in place," outlining the proof of the systemic issue of each vulnerability within the observation itself. This would then be risk-scored based on the overall risk of those vulnerabilities. 
2) Another example would be categorizing a high click-rate/interaction-rate phishing campaign into a single Observation, which we could summarize as "High Click-Rate Observed during Phishing Campaign". While there may be multiple disclosures of a user's account password, there is little need or warrant to individualize each of those human-led errors into its own Observation, even if a user happens to be a member of a privileged group, i.e, IT Admin. 

Definition B: 
1) An example in which the observation is relating to an issue that directly impacts the integrity of the security program would be something like: Active Directory Domain Vulnerable to ECS8. While this Observation is directly related to a vulnerability based on poor configuration management, the vulnerability itself, when **PROVEN** to be exploitable, would directly impact the overarching security of the organization due to the extensive damage and unrestricted access this single vulnerability would provide to the testing team and the criminals they emulate. 
2) Using the example of phishing again, in the event that a single user interacted and fell victim to the campaign, and was the sole failure of the organization for that campaign, which resulted in successful access, then an Observation could be warranted as they alone impacted the security of the organization. It is worth noting, however, that the DREAD risk score of that observation would be reflective of the context and impact that the user's access provided. 

As a counterexample, and one often seen in penetration testing reports, let's consider an example of a "System Vulnerable to Eternal Blue". While Eternal Blue is a critical CVE that results in unauthenticated RCE, in most cases, it's seen on hosts that have no relevance to network security, either due to proper segmentation via domain or logical means, or the host itself not being logged in due to IoT usage. While Eternal Blue is a risk that should be remediated, it is the context of that risk that should be evaluated. If it does not directly impact the integrity of the overarching security program, it alone should not be considered an individual Observation. 

## 1. **Exposure‑Adjusted Backlog Density**

 First, we start with Backlog density, which measures the number of observations still open relative to the exposure class (also referred to as "domain"). Since security is no longer handled in a single exposure class, we must first define a target value for each individual class. 
 - For the logical Class: We define a target mature metric of one outstanding observation per hundred assets, where a ratio of one‑to‑one marks the lowest tier of performance.
 - For the Human Class: we define a target mature metric of one outstanding observation per fifty employees, which includes contractors, where a ratio of two-to-one marks the lowest tier of performance. 
 - For the Physical Class: we define a target mature metric of one outstanding observation per one physical location, where a ratio of two-to-one marks the lowest tier of performance.  

The calculation for determining the backlog density starts by first determining the open ratio for the exposure class in question:

`openRatio_c = openObs_c / denom_c`

- `C` is the exposure class you are measuring(logical, human, physical)
- `OpenObs_c` is the number of still unresolved findings in the exposure class c on the last day of the observation period.
- `denom_c` is the population at risk for that same exposure class, i.e, total endpoints/servers/IoT devices/etc. for logical, total employees for human, total facilities, or badge-controlled endpoints for physical.

We then determine the open score with the following equation:

`openScore_c = clamp( (W - openRatio_c) / (W - T) * 100 , 0 , 100 )`

- Again, `c` is relating to our exposure class. We need to "clamp" or restrict our score from a 0-100 result, so we state that if X is below 0, we set the result to 0, if it is above 100, we set the result to 100
- `T` is our maturity target for the outstanding issue. 
  - For Logic, that would be one per one hundred (100) assets, which would mean `T= 0.01`
  - For Human, that would be one per fifty (50) employees, which would set `T=0.02`
  - For Physical, that would be one per one phsyical location, which would set `T=1`
- `W` is our "worst-case" floor
  - For logical, this would be `W=1.0`
  - For Human, this would be  `W=2.0`
  - For Physical, this would be `W=2.0`

We repeat this equation for all exposure classes being evaluated under the observation period.  This is to ensure that we determine how well an organization handles its volume of remediation over the observed period of time, rather than just the risk score itself.  

Why consider remediation over time? For two organizations from the same industry, if Organization A has two open findings with an average DREAD risk score of "High", while Organization B has twenty open findings with an average DREAD risk score of "Medium", Organization B realistically carries far more risk than Organization A even if the severity average is categorically different. 

## 2) Risk Exposure 

Once we have our open scores for our classes, we can proceed to determine a risk weight. We need a risk-weight metric to serve as a proxy for determining risk volume. To do this, we must first determine the average DREAD risk score for the exposure class:

`avgDREAD_c   = Σ DREAD_open_c / openObs_c`

Where `DREAD_open_c` is the total additive sum of DREAD scores of all the open observations within that class, and `openObs_c` is the total amount of open observations within that class. 

Once we have our average, we can then determine the risk score for the class:

`riskScore_C = clamp( (F – avgDREAD_c) / (F – RT) * 100 , 0 , 100 )`

- We start by clamping the result of `x` between 0 and 100 to ensure we maintain our standard valuation
- We then have to input two new variables of `F` and `RT`
- `F` refers to the DREAD risk score floor, or more colloquially, the worst possible score that an industry should accept. In most cases, this number will be a 7, which is the last round number within the "High" risk category.  It is recommended that when using this framework, the `F` variable never be set higher than 7, as no Observation that receives a critical finding can be realistically risk-accepted. 
- The `RT` variable refers to the DREAD risk score "target". While no target finding is deemed truly accepted, the lower the target number, the better. This value, we determine, will have greater flexibility and be based on the industry and organization risk acceptance profile. The default value for this variable is 4, which is the highest round number within the "Medium" risk category.

Next, we must determine our combined score for all exposure classes. To do this, we first reuse the risk weight from each exposure class and divide it by the total of all open Observation's DREAD scores: 

`riskWeight_c = totalDREAD_c / Σ totalDREAD_all`

Which will give us a final risk score by taking each class's risk weight, multiplying by that class's score, then adding them all up:

`riskScore = Σ( riskWeight_c * riskScore_c )`

This risk score generates a residual-risk score between 0 and 100 that cannot be manipulated by inflating the denominator in a single class, as each class is normalized prior to the risk-weighted blend. 

## 3) SLA Adherence Score 
Once we have finalized a total risk score, we must factor in our final score to determine SLA adherence. While each organization maintains its own SLAs for remediation on Observations and findings, we determined that the following values are mostly industry-accepted and practical for conducting remediation upon receiving a report/notification of them.

- Critical - 1 Day Remediation Window
- High - 7 Day Remediation Window
- Medium - 30 Day Remediation Window
- Low - 180 Day Remediation Window

Other traditional frameworks will state that medium and low should still be resolved within the same month of notification resulting in 15 and 30 day remediation windows respectfully. However, the reality of the modern day IT infrastructure is that these types of Observations and findings largely tend to continue their lifespan as accepted risks due to either the extremely difficult mechanism of exploitation to reach success in the attack path, or the lack of meaningful impact to the overarching security program. This is not to say that the Observations should be ignored entirely. Rather, with more realistic windows to adhere to, IT security teams can better place their efforts into meaningful improvements to the program's maturity, versus artificially attempting to game a system by resolving less important items first. 

The SLA Adherence component is exposure class agnostic and is calculated like so:
```
severitySLA_i = {1, 7, 30, 180}[severity_i]          
timeScore_i = max(0, (2*severitySLA_i - ageDays_i)) / severitySLA_i * 100)
weight_i      = DREAD_i / Σ DREAD
timeWeightedScore = Σ( weight_i * timeScore_i )
```

- We first set our SLA times through the variable `severitySLA_i`.  Which allows us to programmatically determine the SLA by severity of `i`, where the variable `i` is a single Observation. In the code equation above, `severity_i` acts as a criticality "bucket" for the findings within that scoring range.
- We then need to figure out an individual Observation time score, `timeScore_i`, for each Observation reported and actioned against during the observation period. To do this, we take the `severitySLA` for `i` and multiply it by two minus the actual days the observation has been alive, then divide the result by the SLA multiplied by 100. We clamp it at 0. This means that if the Age <= SLA, we return 100; if the Age is 2x the SLA, we return 0; and also if the age is > 2x the SLA, we still return 0. 
- We then create a weighted score, `weight_i`, of the DREAD score of the observation of `i` against the average of all the DREAD scores regardless of exposure class.
- We repeat this process until all observations have received a weight score and time score, then average them, which will give us a time-weighted score.


## Final Calculation
  
Once we have our risk score, open score, and time-weighted score, we can then take each of those values and combine them into a final Observation Score:

`ObsScore = timeWeightedScore * 0.60 + openScore * 0.20 + riskScore * 0.20`

Based on our professional observations, we noted that the most mature organizations are those that can remediate their observations quickly and efficiently, allowing them to focus on continual improvement of their organization. This is why we determined the time-weighted score to be 60% of the grade. The open and risk scores share the remaining 40% evenly, as they play a role in determining the overall residual risk of the changing landscape of their environments. 




