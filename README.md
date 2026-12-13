# ForceDuoApp
Force iPhone Duo's application use latest SDK to adaptive and supports iPhone Duo, normally it just fall back to iPad UI

> [!NOTE]
> **Version 2.1**: works without iCloud Drive. **Version 2.0** added [hotd0g](#credit) (sandbox escape for iOS 15.0 – 27.3 RC), so Force Duo now works on **iOS 27.3 beta 2 and later, up to 27.3 RC**.
> worse_query (patched in 27.3 beta 2) is kept as a fallback for older builds.

# Install
Download `ForceDuo-2.1-unsigned.ipa` from Releases and sign it with Sideloadly, AltStore, SideStore or any other tool.
- iCloud Drive is **not** required: hotd0g forges its request from an iCloud Drive item when there is one. If there is none, or siriactionsd refuses it, Force Duo switches to a hidden file in its own Documents folder automatically.

# Story

Haizz, once again, some of my private bug got burned in the wild. I also found this bug on 24/07/2026 and reported it to Apple on 30/07/2026.

Then the bug (worse_query got burned by forcequit and hotd0g burned by lostfnm, yeah, i also found it on Jul/Aug too :P) and I think it's a time to release how to do it and then i saw someone do the app with automatically patch instead of doing it by my deadass old school way, check the original post [here](https://www.reddit.com/r/sideloaded/comments/1xvhqh4/release_experimental_duo_sdk_remove_the_black/).

I actually do it myself on Genshin Impact by using this bug (worse_query) already for a while, [check this](https://x.com/Little_34306/status/2118348221147992214?a=jNEfqdbm-pyJBUv4170)!

So this is the release post!
Demo (Apple Store app now support iPhone Duo)!
![demo](IMG_1038.PNG)


# Credit
- hotd0g by Simon Münch (lostfnm), GPL-3.0: sandbox escape through siriactionsd + PhotosFileProvider (iOS 15.0 – 27.3 RC)
- [worse_query](https://github.com/forcequitOS/worse_query) by Taj C (forcequit), GPL-3.0
- that reddit post guy
- me

# License
Force Duo includes hotd0g and worse_query, both GPL-3.0, so the whole app is released under the GPL-3.0 (see `LICENSE`).
