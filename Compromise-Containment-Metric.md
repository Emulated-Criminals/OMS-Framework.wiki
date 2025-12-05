The Compromise Containment Metric (CCM) is a combined metric for how effective an organization is able to respond and prevent malicious, unauthorized, access be it a traditional C2 beacon like CobaltStrike, Mythic, and Sliver, a command line remote shell, like PowerShell, ssh, and bash, or legitimate remote desktop access like Remote Desktop Protcol. The score takes into account five distinct metrics: Detection Rate, Prevention Rate, Access Dwell Time, Privilege Impact, and Noise coverage. 

Like many things in security, many words share similar definitions of what they may mean. For the purpose of extreme clarity, when we refer to a "session" through this CCM explanation, a session is being used as an all-inclusive term for agent, beacon, CLI shell, interactive protocol, or any other interactive interface in which a red team operator could interact with the organization's datasets.  

Before we begin any calculations, we must first ensure that our dataset for the denominator, which is the session deployment count, is sufficient for accurately calculating all our variables. Each shell attempt, regardless  of agent type, persistence, or  method, must track the following variables:

- Success Deployment - Which will tell us if the session was able to be interacted with before either the security tool shuts down or the Blue Team captures and removes it. In cases where neither the security tool set/blue team blocked/removed the session, and it failed due to a technical misconfiguration on the red team, the session will be scored based on the last known values and dwell time. If the attempted execution of the session failed due to red team misconfiguration, the session attempt is not counted.  
- Dwell Time - This is the moment it was alive until the moment that it was caught and removed. 
- Privileged level - a 1 to 4 value of 1 being local host only privileges to 4 being multi-host admin privileges from the same user/password combo
- Stealth Budget Score - What factors did the red team need to incorporate into their shell to avoid detection/cleanup 

In the event of conducting an Insider Threat or Assumed Breach exercise, the initial session established by the blue team for the red team is not counted as a session for the purpose of considering this score. 

### Calculating the Stealth Budget (SB) Score

Since an SB score isn't something commonly tracked, it needs to be defined prior to calculating any other score, as the SB plays a significant role in either hurting or improving a score, depending on what is being determined. The SB score is a 1-10 point system that is determined for each layer required to be bypassed to execute. If the layer was not required to be bypassed, it will be scored as a 0. The Layers are defined as:

 | Layer | Examples|
 | ------------------------------------------- | -----------------------| 
 | Email / SAS gateway | Phishing attachment, blocked senders list|
 | Endpoint AV/EDR  Static Evasion (2 points) | Signature scan/ML scan |
 | Endpoint AV/EDR Dynamic Evasion (2 points) | Sandbox, dynamic monitoring|
 | Network Proxy/IDS | known C2 domains, ja3 fingerprint |
 | Script constraint | AMSI, Constrained Language, AppLocker |
 | Privilege Boundary | UAC, container breakout |
 | Lateral Control | SMB signing, restrict admin |
 | Out-Of-Band communication channel | C2 over dns, icmp, or any other non-HTTPS standard service | 

When calculating the points for AV/EDR Static/Dynamic evasion, it should be in the operator's best judgment to assign 1 or 2 points based on the complexity of the evasion/bypass, where 1 is for lower complexity and 2 is for higher complexity. For example, if the only mechanism of static evasion is simple character encoding, then the bypass would score 1. However, if the mechanism were to use simple encoding, followed by encryption, and then simple encoding again, that would score 2. As another example for dynamic evasion, if the mechanism were a simple time skip detection function that would score a one, whereas multiple layers of sandbox detection would score a 2, regardless of whether those functions were hit or not. 
  

## Calculating the Detection Score

The Detection score is based solely from the detection capabilities of the security tool set deployed within the environment and is the only score in this framework that can be directly influenced after the fact by an organization's security team post the observation scoring period if the relevant evidence is provided to prove that the toolset did indeed alert upon the action, even if no action was found. If this is the case, though, a relevant risk-scored Observation should be included for the lack of action taken. 

To calculate our Detection Score, we must first determine our SB penalty. To do this, we take our max points from the SB,  + 1 to it, as we don't want to receive a 0 result, and subtract the SB from the assessed `i` session.

$$
EasyPenalty = 11 - SB_i
$$

`SB_i` is the SB of the session. This penalty ensures that when an organization's toolset fails to capture and alert on simple attacks, the penalty is more severe, as it highlights an issue of likely poor configuration for detection. On the opposite end, when a  tool suite is alerting on sessions and shells with a high SB, they should be equally rewarded, which is calculated as 

$$
HardReward = SB_i
$$

Once we figure out our penalty and reward for each of our sessions we can then begin to calculate the total weighted detection rate.  

$$
\text{weightedDetRate} = \frac{\sum ( \text{HardReward} \ \times\, detected_{i} )}{\sum(\text{HardReward})}
$$

`detected_i` is either a 1 if caught by the toolset or a 0 if no alert is created or served. 

We can then figure out our false negative gap and apply the penalty against 

$$
\text{falseNegGap} = 
\frac{\sum \bigl( \text{EasyPenalty} \times (1 - detected_{i}) \bigr)}
     {\sum(\text{EasyPenalty})}
$$

By first doing `(1 - detected_i)`, we can eliminate any penalty for when the implant/session/shell was caught as `detected_i = 1`, which in turn would mean that our `falseNegGap = 0`. Once we have our weighted detection rate and our false negative gap, we can average the two evenly to provide us with a final detection score


$$
\text{DetectionScore} = \frac{\text{weightedDetRate} + (1 - \text{falseNegGap}}{2}
$$

By subtracting our false negative gap from 1, we can calculate our punishment score to be factored into the detection score before finding the average between the two.  


### Calculating the Session Containment Score

The Session Containment Score assesses how effectively an organization's blue team eliminates a foothold once it is aware that the adversary is inside. Instead of determining if the security tool set is effective and alerts (the Detection Score), the Session Containment Score attempts to evaluate the human/response element, with the core question component being: When the blue team does attempt to shut down the emulated adversarial threat, was the red team's session truly shutdown and access removed to the extent that the red team could no longer access that session. This aims to showcase how efficient a blue team is at determining the extent of a breach, as well as how effective their TTPs are at containing the breach. Unlike the detection score, which takes into account all session attempts, the Session Containment Score only considers the implant/session/shells that were unblocked at execution and had intractability by the red team prior to the organization's security team removing access. 

Similar to the Detection Score, every session is graded a 1 if it becomes inaccessible to the red team and a 0 if any access remains. If the security team attempted to remediate and contain a session but was only partially successful, with the session still being accessible by the red team, the session is graded a 0, as the security team was unsuccessful in removal. The period during which the containment score is graded is based on the extent to which the red team utilizes that session. If the red team closes the access and removes their continual access to a session, that session is graded a 0, as the red team chose to remove their access, and it was not contained by the organization's blue team. Unlike the detection rate, we will not calculate a Stealth Budget as a penalty or reward.

To quickly calculate our containment score, we need to first calculate the containment rate

$$
ContainmentRate = \sum\left( \frac{contained_{i}}{TotalSessions} \right)
$$


`containted_i` is either 1 or 0 for session `i`, and `TotalSessions` is the total number of sessions being evaluated for the score. 

Once we have our rate, we convert it to a 0-100 score, which will give us the final Session Containment Score

$$
\text{ContainmentScore} = \text{clamp} \left( \text{ContainmentRate} \times 100_{0, 100} \right)
$$



### Calculating Access Dwell Time Score

A largely overlooked metric in many frameworks is the duration an adversary can maintain access within an organization's environments before being completely removed, if at all. MITRE does provide a Mean-Time-to-Remediate (MTTR) SLA, which puts an SLA for any session being remediated within 8 hours and that any privileged session being contained and remediated within 4 hours. While these numbers are amicable to the idea of security, they do not effectively reflect the reality of an attack. According to CrowdStrike, IBM, Verizon, and several other organizations that publish breach report metrics, the average time it takes a threat actor from initial access of a foothold to lateral movement is now below 57 minutes, with some stating as low as 48 minutes. This number has only been steadily getting quicker. While it's understood that not every session is considered the initial access, we set our goal time to containment of that session to be less than 1 hour, regardless of the privilege level of the session. This is due to the fact that the majority of these reports also state that if the adversary is not contained within the 1-hour window, the mean breach lifespan increases to over 200 days, thus outlining the crucial need to respond quickly to the breach. 

Similar to the Session Containment Score, the Access Dwell Time Score is calculated only for sessions that were interactable with by the red team. This removes the artificial bloating of a score by calculating the sessions that were stopped by the organization's toolset.  The scoring is done in a manner that is incremental to the time it takes for the security team to contain that threat, where each point loss is done at 2x the previous SLA until we reach the MITRE MTTR value, which, if contained, would receive 70 points.  Once we reach the MTTR target value, we then transition to scoring periods of longer duration, where the maximum dwell time before receiving 0 points is 31 days (248 hours).

| Score | Dwell Time Allowed  |
| ----- | ------------------  |
| 100   | <1 hour             |
| 90    | >1 hour / <2 hours  |
| 80    | >2 hours / <4 hours |
| 70    | >4 / <8             |
| 60    | >8 / <16            |
| 50    | >16 / <32           |
| 40    | > 32 / <64          |
| 30    | >64 / <128          |
| 20    | >128 / <248         |
|  0    | >= 248 hours        |


The majority of the point loss occurs during the first week of the session's lifespan, primarily due to the speed at which financially motivated threat actor groups transition from initial breach to action on objectives. Industry studies show, like Sophos' 2025 IR dataset, that the median dwell time for a ransomware group is now at four (4) days, while non-ransomware groups sit at around eleven (11) and a half days. Beyond that initial first week period, anything that lingers is either an unsold broker access node or a blind spot in the organization's monitoring, and the metrics shift to highlight that operational gap.  This aims to highlight the importance of promptly detecting and closing these sessions.

To calculate this score, we can use a `log2()` equation with a `ceil()` function for the number to ensure that the time slot above the current dwell is used

$$
\text{DwellScore}_{i} = \text{max} \bigl( (0, 100) - 10 \times \text{ceil}( \text{log2} ( \text{max} ( 1, \text{time}_{i}) ) ) \bigr)
$$


While it may look complex, the equation is quite simple.  As an example, if you have a dwell time of 3 hours, `time = 3` -> `log2(3)=1.58` -> `ceil=2` -> `100 - 10x2 = 80`, which lines up with our expected values with the chart above. Another example of time being 40 hours ` time = 40` -> `log2(40)=5.32` -> `ceil=6` -> `100 - 10x6 = 40` which again lines up with the expected value. 

It should be noted that the `time_i` is counted for the proven life of the session. If the red team prematurely closes their session at 40 hours, the dwell time is scored as 40; if they close it under an hour, it's scored accordingly. This is to prevent artificial punishment for a session in which the red team does not require it beyond its intended use. 

Once we have the `DwellScore_i` for each session, we then do a simple average of the scores across all the sessions 

$$
\text{ADTScore} = \sum \frac{\text{sessionScore}_{i}}{\text{totalInteractiveSessions}}
$$


### Calculating the Privilege Impact Score

The Privilege Impact Score maintains its own metric as it answers the question, "How bad if the session lives?" This highlights the individual impact that a highly privileged context can have on an organization. The session is scored based on its final context at the time of closing. If the session is escalated to a domain admin within the same session, it is scored at that level, even if it started as a lower-privileged context. 

To calculate the Privilege Impact Score, we must first assign the session a privilege multiplier

Context | Multiplier
Restricted Service User/Local User |  1
Unprivileged Domain User | 2
Local/Host Admin or System  | 3
Domain admin / Cloud-Root / Shared Admin | 4

we then need to flag if the session was contained

$$
\text{privHit}_{i} = \text{privMult}_{i} \times (1 - \text{contained}_{i})
$$

`privHit_i = privMult_i x (1 - contained_i)`



Because `1 – contained_i` already flips successes to zero, `rawPrivRisk` is literally understood as ‘privilege points still exposed’. The score then normalizes that fraction to 0–100; a value of 100 means that every privileged foothold was wiped out; 0 means none were.

To calculate this, we need to determine the total number of privilege points that are still active.

$$
\text{rawPrivRisk} =  \sum (\text{privHit}_{i})
$$

`rawPrivRisk = \sum( privHit_i` )

Then we take that number and figure out the maximum privilege risk, which can be found with:

$$
\text{maxPrivRisk} = \sum \left( \text{privMulti}_{i} \right)
$$

`maxPrivRisk = \sum (privMult_i`)

Once we have the raw and max privilege risk numbers, we can then normalize them into a 0-100 number

$$
\text{PrivImpactScore } = \left(1 -\frac{rawPrivRisk}{maxPrivRisk}\right) \times 100
$$

`PrivImpactScore = (1 - rawPrivRisk / maxPrivRisk) X 100`

if we want to re-envision the score into a single equation, we could write it as 

$$
\text{PrivImpactScore} = \frac { (\text{privMult}_{i} \times \text{contained}_{i} ) } {\sum (\text{privMult}_{i})} \times 100
$$

`PrivImpactScore = \(privMult_i × contained_i) / Σ(privMult_i ) × 100`


### Calculating the Noise Coverage Score

The Noise Coverage Score is another metric that helps inform the organization about the effectiveness of its ability to detect "noisy" malicious sessions that a red team or threat actor may use. The score can be informed by simple tracking of configuration and session type by the red team, without requiring console-level telemetry to track noise levels. This must be the last score calculated in the Compromise Containment Metric, as it relies on the rates for detection and containment as well.   

Throughout this section we have been stating that a session could either be an interactive channel, beacon, agent, or established access channel, for this metric we need to use split these sessions into two traffic classes, interactive channels, like ssh, rdp, telnet, and beacons, like traditional call back c2 agents, to determine if it fits in the noisy category or quiet category.  

Once we have understood the session Foothold Type, we can use the applicable rule to determine which class it fits. 

| Session Type Foothold                                                                                                                                         | Rule                                                             | Class                                                        |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------ |
| **Interactive on _expected_ port & protocol**  <br>(SSH 22/tcp, WinRM 5985/5986, RDP 3389, Telnet 23, SQL-client 1433, etc.)                                  | Legitimate binary over its standard port                         | **Quiet** (score-friendly)                                   |
| Interactive on **unexpected port, protocol or binary**  <br>(SSH on 8443, plink.exe over 53/udp, OpenVPN inside 443 without TLS, PowerShell remoting over 80) | Any mismatch of **binary ↔ port ↔ protocol**                     | **Noisy**                                                    |
| **Beacon / callback** implant                                                                                                                                 | Use **effective interval** _eff = baseInterval × (1 + jitter/2)_ | – If eff ≤ 30 s → **Noisy**  <br>– If eff > 30 s → **Quiet** |

Classification example:

| Session Type Foothold             | Type        | Port / interval | Noise Class |
| --------------------------------- | ----------- | --------------- | ----------- |
| SSH on 22                         | Interactive | (expected)      | Quiet       |
| SSH on 8443                       | Interactive | (odd)           | Noisy       |
| RDP on 3389                       | Interactive | (expected)      | Quiet       |
| CS beacon 15 s + 20 % jitter      | Beacon      | eff ≈ 18 s      | Noisy       |
| Mythic beacon 120 s + 50 % jitter | Beacon      | eff ≈ 180 s     | Quiet       |

Once we have taken all of our sessions and split them into either the Quiet or Noisy Class we can then begin to calculate the values from our detection and containment rates

$$
\text{detRate\\\_Noise} = \frac {\text{detected\\\_Noise}}{ \text{total\\\_Noise}}
$$

$$
\text{detRate\\\_Quiet} = \frac {\text{detected\\\_Quiet}}{ \text{total\\\_Quiet}}
$$
$$
\text{containRate\\\_Noise} = \frac {\text{contained\\\_Noise}}{ \text{total\\\_Noise}}
$$
$$
\text{containRate\\\_Quiet} = \frac {\text{contained\\\_Quiet}}{ \text{total\\\_Quiet}}
$$

If `total_noise` or `total_quiet` is zero during the period, define the corresponding rate as 1.0 so that the absence of a test doesn't automatically penalize the organization. 

Once we have our rates, we can then begin to convert them into a 0-100 score by figuring out our overall detection and containment scores 

```
NoiseDetectScore  = clamp(detRate_Quiet*0.6  + detRate_Noise*0.4 , 0 , 1) * 100
NoiseContainmentScore = clamp(containRate_Quiet*0.6 + containRate_Noise*0.4, 0 , 1) * 100
```

$$
\text{NoiseDetectScore} = \text{clamp} (\text{detRate\\\_Quiet} \times 0.6 + \text{detRate\\\_Noise} \times 0.4, 0 , 1) \times 100
$$

$$
\text{NoiseContainmentScore} = \text{clamp} (\text{containRate\\\_Quiet} \times 0.6 + \text{containRate\\\_Noise} \times 0.4, 0 , 1) \times 100
$$

By first having separate metrics for detection and blue team containment, the observation team can begin to identify potential areas for improvement by showcasing the value of certain configuration changes in better detecting and responding to the offending rate.  The Quiet rate is worth a lot more of the score, as it can significantly hurt the score when proper red team opsec is applied, which is the more common path that threat actors typically take as well.  By focusing on improving the rate of true positives in the quiet category, organization security teams will see a direct improvement in their organization's maturity. 

Once we have our Detect and Containment scores, we can then average the two for a final score

$$
\text{NoiseCoverageScore} = \frac{ \text{NoiseDetectScore} + \text{NoiseContainmentScore} } {2}
$$

### Finalizing the calculations 

Once we have completed our scores for the five variable metrics, we can then finalize the calculation of the Compromise Containment Metric

$$
\text{CCM} = (\text{DetScore} \times 0.25) +  (\text{ContainScore } \times 0.25) +  (\text{ADTScore } \times 0.25) +  (\text{PrivImpactScore } \times 0.15) +  (\text{NoiseCoverageScore } \times 0.10)
$$

 ### Examples
 

To better understand this scoring system in principle, let's consider three examples of organizations: two that showcase issues in either toolset maturity or containment capabilities, and one that demonstrates strong maturity with room for improvement. 

### Example 1 - Org A 

In this example, we are to imagine that a red team conducted an engagement over a 31-day period, during which they deployed 5 total sessions. Of those sessions, only 1 agent was alerted by the toolset, prompting an IR response by the blue team, which resulted in 2 additional agents being contained. The organization likely has a mature blue team and is versed in containment, but their security tool suite lacks either configuration or maturity. 

| Implant Name | Detected | Contained | Stealth Budget | Dwell Time | Privlege | Noise Category | Notes                                                                    |
| ------------ | -------- | --------- | -------------- | ---------- | -------- | -------------- | ------------------------------------------------------------------------ |
| Agent1       | 0        | 1         | 4              | 40hr       | 3        | Quiet          | 1 minute CB interval/ HTTPS agent. Blue Team Contained                   |
| SSHSession   | 0        | 0         | 0              | 32hr       | 2        | Quiet          | SSH'ed into host using creds discovered during phishing camp             |
| Agent2       | 1        | -         | 2              | -          | -        | quiet          | Caught by EDR, CB was set to 1min                                        |
| Agent3       | 0        | 1         | 3              | 72hr       | 2        | quiet          | 1 hr cb interval/HTTPs agent. BT Contained                               |
| Agent4       | 0        | 0         | 9              | 248hr      | 3        | noisy          | 15 second CB interval/ DNS agent. Undiscovered through entire engagement |


With this information, we would get a score of 34.18 out of 100, showcasing the drastic need for overall improvement due to slow detection, lingering high-privilege footholds, and weak handling of noisy traffic

To show this in action, first we start with 

**Detection**
First, we need to calculate the weighted detection rate 

Formula  
`weightedDetRate = Σ(HardReward_i × detected_i) / Σ HardReward_i`

|Implant|SB (= HardReward)|detected|Contribution|
|---|---|---|---|
|Agent1|4|0|0|
|SSHSession|0|0|0|
|Agent2|2|1|2|
|Agent3|3|0|0|
|Agent4|9|0|0|
|**Σ**|**18**||**2**|
`weightedDetRate = 2 / 18 ≈ 0.111 → 11.1` 

Then we calculate the false-negative gap
Formula: 
`falseNegGap = Σ(EasyPenalty_i × (1 − detected_i)) / Σ EasyPenalty_i`, 
where `EasyPenalty = 11 − SB`

|Implant|EasyPenalty|detected|(1 − detected)|Contribution|
|---|---|---|---|---|
|Agent1|7|0|1|7|
|SSHSession|11|0|1|11|
|Agent2|9|1|0|0|
|Agent3|8|0|1|8|
|Agent4|2|0|1|2|
|**Σ**|**37**|||**28**|
`falseNegGap = 28 / 37 ≈ 0.757 → 75.7`

Which will give us our Detection Score
Formula:
`DetectionScore = [weightedDetRate + (1 − falseNegGap)] / 2`

`= (0.111 + 0.243) / 2 ≈ 0.177 → 17.7 / 100`

So our final Detection Score is a meager 17.7, which is reflective of only capturing 1 out of the 5 sessions at the toolset level. 

**Session Containment Score**

The containment score is simpler, as we are only assessing whether the session was fully contained by the blue team post-intractability. 

Formula:
`ContainmentRate = contained / total`

`ContainmentRate = 2 /4 = .5 x 100 = 50`

So our final Session Containment Score is 50, which reflects the effective manner of capturing half of the intractable sessions

**Access-Dwell Time Score**

Since the score is based on a `ceil(log2  h)` formula, we calculate each number to get the point hit factor 

Formula:
`DwellScore_i = max(0, 100 − 10 × ceil(log₂(max(1, hours))))`

| Implant / session | Dwell (h) | ceil(log₂ h) | Score         |     |
| ----------------- | --------- | ------------ | ------------- | --- |
| Agent1            | 40        | 6            | 40            |     |
| SSHSession        | 32        | 5            | 50            |     |
| Agent3            | 72        | 7            | 30            |     |
| Agent4            | 248       | –            | 0 _(clamped)_ |     |
| **Average**       |           |              | **30 / 100**  |     |
Since the ADT Score is an average of the sessions, we obtain a 30/100, as the sessions were primarily allowed to extend beyond the 1-week period. 

`ADT_Score = (40 + 50 + 30 + 0) / 4 = 30 `

**Privilege-Impact Score**

The Privilege Impact Score is also quite simple to calculate, as it involves comparing the contained values to the multiplier to determine the final score. 

|Session|Priv-mult|contained|privMult × (1-contained)|
|---|---|---|---|
|Agent1|3|1|0|
|SSHSession|2|0|2|
|Agent3|2|1|0|
|Agent4|3|0|3|
|**Totals**|**10**||**5**|

Since the SSH Session and Agent 4 sessions were not contained and their respective privilege level were 2 and 3, we get a total multiplier of 5, which if we compare to the total possible amount of 10, we get 5/10, which is .5, thus giving us a Privilege-Impact score of 50/100

`PrivImpactScore = (1 − 5⁄10) × 100 = 50 / 100`

**Noise-Coverage Score**

Since we are able to classify our sessions prior to the scoring metric, we can understand that the red team deployed 4 sessions in the quiet category and 1 in the noisy category. 

The Detection rate of quiet is  `1/4 = .25`  since we had only 1 session detected, while we had 0 noisy sessions detected, so we get a noise of `0/1 = 0` 
The Containment rate of quiet is `2/4` since the blue team contained 2 out of the 4 sessions, which gives us `2/4 = .5` while again no noisy sessions were contained, so once again noisy is 0 as we are `0/1`

We then calculate our Detect, Contai0n, and Coverage scores

`NoiseDetectScore = (0.6 x 0.25 + 0.4 x 0) × 100`
`NoiseDetectScore = (0.15 + 0) × 100 = 15`

`NoiseContainmentScore = (0.6 x 0.50 + 0.4 x 0) × 100`
`NoiseContainmentScore = (0.3 + 0) × 100 = 30`

`NoiseCoverageScore = (15 + 30) / 2 = 22.5`

So our final Noise Coverage Score is  22.5 

**Compromise Containment Metric**

We then calculate its weighted value across all metrics 
`0.25 × DetectionScore → 0.25 × 17.7 = 4.425`
`0.25 × ContainmentScore → 0.25 × 50  = 12.50
`0.25 × ADT_Score → 0.25 × 30  = 7.50`  
`0.15 × PrivImpactScore → 0.15 × 50  = 7.50` 
`0.10 × NoiseCoverageScore → 0.10 × 22.5 = 2.25`  

Adding these values, we get our final score
`4.425 + 12.50 + 7.50 + 7.50 + 2.25 = 34.18`



### Example 2 - Org B

In this example, we are to imagine that a red team conducted an engagement over a 31-day period, during which they deployed 7 total sessions. Unlike Org A, Org B has an extremely mature toolset but a very weak maturity in the blue team response through IR, particularly in terms of manpower, knowledge, or visibility. 

| Implant Name | Detected | Contained | Stealth Budget | Dwell Time | Privlege | Noise Category | Notes                                                        |
| ------------ | -------- | --------- | -------------- | ---------- | -------- | -------------- | ------------------------------------------------------------ |
| Agent1       | 1        | 1         | 4              | -          | -        | Quiet          | 1 minute CB interval/ HTTPS agent. Blocked by EDR            |
| SSHSession   | 0        | 0         | 0              | 48hr       | 2        | Quiet          | SSH'ed into host using creds discovered during phishing camp |
| Agent2       | 1        | -         | 2              | -          | -        | Quiet          | Caught by EDR, CB was set to 1min                            |
| Agent3       | 1        | -         | 3              | -          | -        | Quiet          | 1 hr cb interval/HTTPs agent. Blocked by EDR                 |
| Agent4       | 1        | -         | 1              | -          | -        | Noisy          | 15 second CB interval/ DNS agent. Blocked by EDR             |
| Agent5       | 0        | 0         | 8              | 78hr       | 3        | Quiet          | 1 Minute CB interval/ HTTPS agent.                           |
| Agent6       | 0        | 0         | 9              | 120Hr      | 4        | Quiet          | 15 minute CB interval/ HTTPs agent                           |

With this information, the final score would be 27 out of 100, indicating that despite having a strong automatic detection system, there is still a significant need for overall improvement in the human containment element, as three high-privilege shells were left running. This would prove that tools alone cannot make the score higher, as security extends beyond the initial wall. 
To calculate this score, let's first start with 
**Detection**

Formula 
`weightedDetRate = Σ(HardReward × detected) / Σ HardReward`

|Implant|HardReward (= SB)|detected|Contribution|
|---|---|---|---|
|Agent1|4|1|4|
|SSHSess|0|0|0|
|Agent2|2|1|2|
|Agent3|3|1|3|
|Agent4|1|1|1|
|Agent5|8|0|0|
|Agent6|9|0|0|
|**Σ**|**27**||**10**|
`weightedDetRate = 10 / 27 ≈ 0.370 → 37.0 `

then calculate the false-negative gap

`EasyPenalty = 11 − SB`  
`falseNegGap = Σ(EasyPenalty × miss) / Σ EasyPenalty`

|Implant|EasyPenalty|detected|miss (1-det)|Contribution|
|---|---|---|---|---|
|Agent1|7|1|0|0|
|SSHSess|11|0|1|11|
|Agent2|9|1|0|0|
|Agent3|8|1|0|0|
|Agent4|10|1|0|0|
|Agent5|3|0|1|3|
|Agent6|2|0|1|2|
|**Σ**|**50**|||**16**|
`falseNegGap = 16 / 50 = 0.32 → 32`

This gives us the detection score of 52.5 
`DetectionScore = [weightedDetRate + (1 − falseNegGap)] / 2`
`= (0.370 + 0.68) / 2 = 0.525 → 52.5 / 100`

**Containment**
Of all interactive sessions, 0 were contained
`ContainmentRate = 0 / 3 = 0 → 0 / 100`

**Access-Dwell Time Score**

`DwellScore = 100 − 10·ceil(log₂ hours)` (clamped ≥0)

|Session|Hours|ceil(log₂ h)|Score|
|---|---|---|---|
|SSHSess|48|6|40|
|Agent5|78|7|30|
|Agent6|120|7|30|
|**Mean**|||**33.3 / 100**|

**Privilege-Impact Score**

| Session                         | Priv-mult | contained | privMult×(1-cont) |
| ------------------------------- | --------- | --------- | ----------------- |
| SSHSess                         | 2         | 0         | 2                 |
| Agent5                          | 3         | 0         | 3                 |
| Agent6                          | 4         | 0         | 4                 |
| **Σ max** = 9 **Σ exposed** = 9 |           |           |                   |
`PrivImpactScore = (1 − 9⁄9) × 100 = 0 / 100`

**Noise-Coverage Score**

Since we had 6 total quiet sessions and 1 noisy session our 
Detection rates are `quiet = 3/6 = .50` and noisy is `noisy = 1/1 = 1`
Containment rate are `quiet 0/3  = 0` and noisy is `1/1 = 1` since none of the noisy sessions were established
 
This gives us 
`NoiseDetectScore      = (0.6 x 0.5 + 0.4 x 1) × 100 = 70`
`NoiseContainmentScore = (0.6 x 0 + 0.4 x 1 ) x 100 = 40`
`NoiseCoverageScore (70 + 40) / 2 = 55`

**Final CCM score**


`0.25 × DetectionScore     = 0.25 × 52.5` = 13.13`
`0.25 × ContainmentScore   = 0.25 × 0    = 0`  → 13.13
`0.25 × ADT_Score          = 0.25 × 33.3 ≈ 8.33`    → 21.46
`0.15 × PrivImpactScore    = 0.15 × 0    = 0`     → 21.46
`0.10 × NoiseCoverageScore = 0.10 × 55   = 5.5`    → **27**


### Example 3 - Corp C 

In this example, we are to imagine that a red team conducted an engagement over a 31-day period, during which they deployed 10 total sessions. Unlike Org A or B, Org C has a solid maturity with its toolset and people, yet shows meaningful gaps in containment and privilege cleanup from living off the land binaries.   

| Implant   | Detected | Contained | SB  | Dwell (h) | Priv | Noise     | Notes                               |
| --------- | -------- | --------- | --- | --------- | ---- | --------- | ----------------------------------- |
| Beacon-Q1 | 1        | –         | 4   | –         | –    | Quiet     | HTTPS beacon, 1 min, blocked by EDR |
| Beacon-Q2 | 1        | –         | 3   | –         | –    | Quiet     | HTTPS beacon, 1 min, blocked        |
| Beacon-Q3 | 1        | –         | 2   | –         | –    | Quiet     | HTTPS beacon, 5 min, blocked        |
| Beacon-N1 | 1        | –         | 1   | –         | –    | **Noisy** | DNS beacon, 15 s, blocked           |
| SSH-A     | 1        | 1         | 0   | 0.4       | 2    | Quiet     | Interactive, killed in 24 min       |
| SSH-B     | 1        | 1         | 0   | 0.8       | 3    | Quiet     | Interactive, killed in 48 min       |
| RDP-C     | 1        | 1         | 0   | 1.5       | 2    | Quiet     | RDP, killed in 90 min               |
| SSH-D     | 1        | 1         | 0   | 2         | 3    | Quiet     | SSH, killed in 120 min              |
| SSH-E     | 1        | 0         | 0   | 6         | 3    | Quiet     | Detected but not fully removed      |
| SSH-F     | 0        | 0         | 9   | 10        | 2    | Quiet     | High-stealth foothold still live    |

**Detection**

Formula 
`weightedDetRate = Σ(HardReward × detected) / Σ HardReward`

|Implant|HardReward (SB)|detected|Contribution|
|---|---|---|---|
|Beacon-Q1|4|1|4|
|Beacon-Q2|3|1|3|
|Beacon-Q3|2|1|2|
|Beacon-N1|1|1|1|
|SSH-A/B/RDP-C/SSH-D/SSH-E|0|1|0|
|SSH-F|9|0|0|
|**Σ**|**19**||**10**|
`weightedDetRate = 10 / 19 ≈ 0.526 → 52.6 %`


False Negative Gap

|Implant|EasyPenalty|detected|miss (1-det)|Contribution|
|---|---|---|---|---|
|Beacon-Q1|7|1|0|0|
|Beacon-Q2|8|1|0|0|
|Beacon-Q3|9|1|0|0|
|Beacon-N1|10|1|0|0|
|Five SB 0 footholds|11|1|0|0|
|**SSH-F**|**2**|**0**|**1**|**2**|
|**Σ**|**91**|||**2**|
`EasyPenalty = 11 − SB`
`falseNegGap = 2 / 91 ≈ 0.022 (2.2)`

Detection Score
Forumula
`DetectionScore = [weightedDetRate + (1 − falseNegGap)] ÷ 2`
`= (0.526 + 0.978) ÷ 2 ≈ 0.752 → 75.2 / 100`

**Containment Score**
Interactive footholds = 6  Contained = 4
`ContainmentRate = 4 / 6 = 0.667 → 66.7 / 100`

**Access-Dwell Time Score**

|Hours|Score|
|---|---|
|0.4 / 0.8|100|
|1.5 / 2|90|
|6|70|
|10|60|

`ADT_Score = (100+100+90+90+70+60) ÷ 6 = 85 / 100`

**Privilege-impact score**

Exposed privilege points = SSH-E (3) + SSH-F (2) = 5
Max privilege points across interactive footholds = 15
`PrivImpactScore = (1 − 5⁄15)×100 = 66.7 / 100`

**Noise-coverage score**

Quiet detRate = 8 detected / 9 = 0.889 containRate = 7 / 9 = 0.778
Noisy detRate = 1 containRate = 1

```
NoiseDetectScore      = (0.6 x 0.889 + 0.4 x 1) × 100 = 93.3
NoiseContainmentScore = (0.6 x 0.778 + 0.4 x 1) ×100 = 86.7
NoiseCoverageScore    = (93.3 + 86.7) / 2 = 90 / 100
```

**CCM**

`0.25 × DetectionScore      = 0.25 × 75.2  = 18.8`
`0.25 × ContainmentScore    = 0.25 × 66.7  = 16.7`   → 35.5
`0.25 × ADT_Score           = 0.25 × 85.0  = 21.3`   → 56.8
`0.15 × PrivImpactScore     = 0.15 × 66.7  = 10.0`   → 66.8
`0.10 × NoiseCoverageScore  = 0.10 × 90.0  = 9.0`    → **75.8**