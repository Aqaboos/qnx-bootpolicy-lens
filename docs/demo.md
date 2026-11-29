# BootPolicy Lens demo storyboard

**Run time:** about 2 minutes 30 seconds. Record the Windows terminal and local HTML report in English. Run the commands from the source root. Use the original fixtures shown below and keep the terminal font large enough for source lines and rule IDs to be legible.

## 0:00–0:20 — What the tool reviews

**Show:** `examples/review.build`, with the service launch and policy push visible together.

**Say:** “BootPolicy Lens reviews QNX 8.0 image deployment inputs on Windows. It reads the image command, startup buildfile, and text security policy together. Here, a service is listed before the command that applies the compiled policy.”

## 0:20–1:10 — Follow the finding to its source

**Run:**

```powershell
python -m qnx_guard --buildfile examples/review.build --policy examples/review.policy --mkqnximage-cmd 'mkqnximage --secpol=open --policy=review.policy' --format html --out reports/demo.html --fail-on none
Start-Process (Resolve-Path reports/demo.html).Path
```

**Show:** The startup timeline and `QNX-BOOT-PUSH-AFTER-SERVICE`. Highlight the two cited lines, then show the policy-generation, image-mode and recursive path-grant findings.

**Say:** “The boot-order finding points to the service at line four and the policy push at line five. The same report shows that the image command uses open generation mode and the text policy grants a resource manager attachment across the path space.”

## 1:10–1:45 — Review the revised inputs

**Run:**

```powershell
python -m qnx_guard --buildfile examples/secure.build --policy examples/secure.policy --mkqnximage-cmd 'mkqnximage --secpol=secure --policy=secure.policy'
```

**Show:** The revised timeline starts with the policy push. The scanner reports zero findings.

**Say:** “In the revised example, the policy push comes before the services, and the image command selects secure mode. Zero findings means none of the scanner’s rules matched this input. Image construction and runtime enforcement require separate verification.”

## 1:45–2:15 — Show QNX 8.0 source evaluation

**Run:** `python -m evaluation.official_bsp`. Allow the download to finish before recording this segment if network timing is unpredictable, and show the actual completed output.

**Show:** The recognized startup lines from the pinned Raspberry Pi 4 and Pi 5 buildfiles. Show the late and early policy-push controls and their different results.

**Say:** “The evaluator checks pinned QNX SDP 8.0 board-support sources. On a local copy of the Pi 4 source, inserting the same policy push after the first recognized service triggers a finding. Moving it before the service clears the finding.”

## 2:15–2:30 — Reproduce the workflow

**Show:** The repository README and the codelab link.

**Say:** “Run the source examples with Python or install the `bootpolicy-lens` command. The codelab walks through the review, and SARIF output can carry findings into CI. The demo uses static inputs. Licensed compiler and target boot validation are still pending.”
