# Read-only Windows patch rule preview

In the existing Windows update worklist, read the cached data for a frozen
device selection, then open **Patch rule preview**. Choose a minimum vendor severity. The three counts refer to **devices**, not
updates or the entire fleet:

- **With matches**: a complete, current observation contains at least one definite match.
- **No matches**: a complete, current observation contains no rows or only definite
  below-threshold rows. An unknown severity or incomplete row cannot prove zero.
- **Needs review**: evidence is missing or ineligible, or no definite match is known
  and at least one row cannot be assessed.

Choose a count, then a device to see the exact update rows, reasons and original
capture time. Only the currently eligible members of the frozen selection enter
the cache view. Losing or regaining a member clears that batch; reading it again
requires an explicit click. No new member joins the frozen selection.

The preview evaluates only complete, current reports already kept by the
worklist. Unread, denied, unavailable, stale or incomplete evidence is not
evaluated. An empty successful cache result means there were no rows in that
result; it says nothing about patch coverage. Cache freshness itself is unknown.

No extra request, stored rule, target selection change, approval, installation or
reboot is introduced. Existing access, expiration, session and batch limits
remain authoritative. A new read or leaving the worklist clears the preview.
