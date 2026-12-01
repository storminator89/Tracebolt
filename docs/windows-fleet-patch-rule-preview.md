# Read-only Windows patch rule preview

In the existing Windows update worklist, read the cached data for a frozen
device selection, then open **Patch rule preview**. Choose one device and a
minimum vendor severity to see why each exact retained update meets the rule,
falls below it, or cannot be evaluated because severity or metadata is incomplete. Original capture time and exact
update ID/revision remain visible; selecting a different device cannot borrow
another device's severity for the same update.

The preview evaluates only complete, current reports already kept by the
worklist. Unread, denied, unavailable, stale or incomplete evidence is not
evaluated. An empty successful cache result means there were no rows in that
result; it says nothing about patch coverage. Cache freshness itself is unknown.

No extra request, stored rule, target selection change, approval, installation or
reboot is introduced. Existing access, expiration, session and batch limits
remain authoritative. A new read or leaving the worklist clears the preview.
