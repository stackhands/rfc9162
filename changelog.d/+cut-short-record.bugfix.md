A pack opens again after a record that did not fit on the disk.
The next record of the same writer went over the head of the one that was cut short and left the rest of it behind, and with more than 64 KiB left every open failed with `pack record fails its digest`.
A writer whose write or sync failed now reads the end of the pack again before its next change, and cuts off what is not whole.
