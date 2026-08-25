
from .types import AppType

_PATTERNS = [
    (AppType.GOOGLE, ("google","gstatic","googleapis","ggpht","gvt1")),
    (AppType.YOUTUBE, ("youtube","ytimg","youtu.be","yt3.ggpht")),
    (AppType.FACEBOOK, ("facebook","fbcdn","fb.com","fbsbx","meta.com")),
    (AppType.INSTAGRAM, ("instagram","cdninstagram")),
    (AppType.WHATSAPP, ("whatsapp","wa.me")),
    (AppType.TWITTER, ("twitter","twimg","x.com","t.co")),
    (AppType.NETFLIX, ("netflix","nflxvideo","nflximg")),
    (AppType.AMAZON, ("amazon","amazonaws","cloudfront","aws")),
    (AppType.MICROSOFT, ("microsoft","msn.com","office","azure","live.com","outlook","bing")),
    (AppType.APPLE, ("apple","icloud","mzstatic","itunes")),
    (AppType.TELEGRAM, ("telegram","t.me")),
    (AppType.TIKTOK, ("tiktok","tiktokcdn","musical.ly","bytedance")),
    (AppType.SPOTIFY, ("spotify","scdn.co")),
    (AppType.ZOOM, ("zoom",)),
    (AppType.DISCORD, ("discord","discordapp")),
    (AppType.GITHUB, ("github","githubusercontent")),
    (AppType.CLOUDFLARE, ("cloudflare","cf-")),
]
def sni_to_app_type(sni: str) -> AppType:
    if not sni: return AppType.UNKNOWN
    s = sni.lower()
    for app, patterns in _PATTERNS:
        if any(x in s for x in patterns):
            return app
    return AppType.HTTPS
