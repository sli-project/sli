# Weekly domain review

[Русская версия](../ru/weekly-domain-review.md) · [Guides](README.md)

This page describes a version under test. The separate print permission requires schema 593. The Telegram digest requires schema 595 and support for private-chat confirmation in the installed server. The original beta-1 release with schema 583 lacks these features. The Telegram workflow has been verified with a test transport.

## Open and print the review

1. On the **Problems** home page, select a single domain and open **Weekly domain review**. The review loads on demand and covers seven completed calendar days in the selected time zone.
2. Review the confirmed AD settings assessments, recorded decisions and up to three current priority risks. The risk list reflects the time the review was generated. Coverage notes identify where data or access is insufficient. “Marked fixed” records an operator’s decision. Confirming the object’s state requires a separate check.
3. Select **Print review** when available. Printing requires a separate domain assignment granting view and export access to the printable review, the report export capability and access to its sources. The printout contains the aggregates these permissions allow.

## Enable the digest in a private Telegram chat

1. Sign in as an administrator with permission to manage notifications. Under **Administration → Notifications**, configure Telegram and enable a rule that you both own and receive. Then, under **Rules**, open **Weekly Telegram review**.
2. Choose the domain, your rule, the day, local time, time zone and digest language. Select **Send confirmation code**, enter the code from your private chat, and select **Confirm private chat**. The code expires after five minutes. An existing ordinary Telegram binding still requires this confirmation.
3. Select the consent checkbox and **Enable weekly delivery**. The first digest is scheduled for the next applicable slot after activation. It covers seven completed days before the delivery date in the schedule’s time zone. Changing the time zone changes future review windows. **Weekly delivery is scheduled** confirms the schedule.

SLI checks permissions and the private chat before queueing and again before sending. Telegram receives the available aggregates. The message omits object and personal names, problem IDs, raw events and operator notes.

## Disable delivery or revoke consent

- **Disable weekly delivery** stops the schedule. **Revoke chat confirmation** withdraws consent for that chat to receive the digest. To resume, confirm the current binding if needed and explicitly enable delivery again.
- SLI blocks delivery when permissions are revoked, the rule changes, the channel is disabled or the chat binding changes. Check the status in the same panel. Messages already accepted by Telegram remain with the recipient. An unknown delivery outcome is final for that attempt. A scheduled slot expires after seven days.
- SLI clears the job payload when the job finishes. Routine maintenance removes job records 30 days after the scheduled delivery time. SLI retains the most recent queued slot, which prevents cleanup from triggering a repeat.
