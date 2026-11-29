# Banned image references

The bot compares incoming images against every supported file in this directory
with a perceptual hash (`phash`). A match adds the `banned_image` signal.

The original seed files are screenshots of the MrBeast / Masowin / Zorewin /
Merowin impersonation campaign. The descriptive files below are crops generated
from those screenshots so that cropped reposts still match:

| File | Content |
|------|---------|
| `mrbeast_withdrawal_success_popup.jpg` | Fake "$2700 withdrawal success" popup |
| `mrbeast_pinned_post_2500.jpg` | Fake X post offering a $2,500 bonus |
| `mrbeast_pinned_post_5600.jpg` | Fake X post offering a $5,600 bonus |
| `mrbeast_pinned_post_zorewin.jpg` | Fake X post promoting `zorewin.cc` |
| `masowin_bonuses_panel.jpg` | Fake casino bonuses page |

Use `/config banned-add` to add a new reference image. The command stores it in
this directory and clears the detector cache immediately.
