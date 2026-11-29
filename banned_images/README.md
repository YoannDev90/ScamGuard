# Banned image references

The bot compares incoming images against every supported file in this directory
with a perceptual hash (`phash`). A match adds the `banned_image` signal.

Files use random identifiers on purpose. Do not rename them to describe a
campaign, brand or scam family, and do not add a public filename-to-content map.

Use `/config banned-add` to add a new reference image. The command stores it in
this directory with a random name and clears the detector cache immediately.
