# 68RG (and ~~ZRB~~)

## Research

[Research index](docs/research/README.md)

## What is this?

tldr: root ssh access to GR86/BRZ Denso headunits (not for endusers atm)

There is a company that will go unnamed that has created a method to get wireless carplay, wireless android auto, maps on cluster/dash (can draw to 480x272 canvas on it), and whatever other custom app you want on your headunit for the small small price of 200$ with license keys. I believe you should have access and control to your hardware and car that you own, so I went digging to figure out how they achieved this. I stopped at acquiring root ssh access so it's up to you to continue building cool things (personally got wireless carplay on my unit) like customizable DSP as an alternative to external DSPs, telemetry saving similar to Honda LogR for autox and track days synced with the builtin track timer and racechrono, instagram reels (~~don't drive distracted~~) on the dash, and more. the headunit is your oyster.

> **NOTE:** I will probably package wireless CarPlay soon™ since I already have it working on my physical, or maybe I'll add the headunit to GTA 6... who knows
![wireless carplay in emulated headunit](docs/images/wireless-carplay.png)

## How it work?

There are two ways I've gotten ssh access on my USDM 2024 GR86.

### Custom partial update package (MSOC)

The first way is by creating a custom partial update package targeting MSOC created from an existing firmware dump. Then flashing it onto the headunit through the dealership menu (footnote? accessible by holding left and right skip and pressing volume button/mute 6 times) which allows for software updates via usb. There are a few issues to note with this method. It either requires prior access to the headunit to produce a dump or acquiring a firmware update package for the headunit from an official source. The only other requirements are that the version number is greater than the installed or if it is all Z's to bypass version check. Personally for packaging this for endusers I would avoid this method as it can differ by regions, slow, and carries more risk directly writing to the eeprom.

### iAP2 exploit (likely commercial approach)

And here's how this unnamed company is likely doing it. The gist is well iap2 -> buffer overflow in cover art file transfer -> oob memory write as root -> write to libc -> boom. The exploit can be triggered by a jailbroken iOS device, m series macbook, esp32, rpi, or any other device that can emulate the iap2 protocol enough to trigger the cover art file transfer. This is a much faster, nicer approach that also has the benefit of writing only to ram/memory initially and being able to just shut off the car for 3 mins and restart if it fails.

## Will I release anything else with this in the future?

Probably not, I saw the post about the unnamed company on r/GR86 and honestly got nerd sniped into figuring this out because 200$ is outrageous for this. I believe the community can build much greater things given easier access to do so!

## Questions?

If you have any additional questions, I am probably not of help but create a github issue and I'll most likely respond. If it is something that you can figure out by reading through the repo or by pointing to the repo to a stochastic parrot, I am less likely to respond.

## Credits

Yes, this was llm assisted, but I also spent the last 3 days alongside my parrot working on this. The unnamed company's work is also credited with hinting me towards the iap2 path via their instructions to open media -> ipod/iphone and for making me work on this.

Would also like to give credit to [rmroller](https://github.com/rmroller) for independently figuring out the iap2 path after our discussion about it.

Now, go do great things!

## Feed my parrots

If you find this project helpful, consider sponsoring me on GitHub so I can buy bird food:

[Feed the birbs on GitHub Sponsors](https://github.com/sponsors/hp3721)