# A share URL is not a direct publisher link

This standalone, standard-library Python example checks a parsed destination rather than searching for a domain substring. It makes no network requests and contains no private application source. It is useful for a static directory audit: a social-share link can contain the publisher's full URL without pointing directly to that publisher.

I maintain Riddle List. This original teaching example was prepared with AI assistance and checked locally before publication. The [Wordle guide and official publisher reference](https://riddlelist.com/games/wordle/) gives context for a directory's distinction between a guide and an outbound play link. The test hosts use the reserved `.example` namespace; they are not actual publishers or current game answers.

## Run the finite checks

Save the complete source below as `direct_links.py`, then run `python direct_links.py` with Python 3.10 or later. It uses only the standard library and does not read credentials, follow links or change files. The suite contains 24 literal destination cases plus a parsed-anchor counterexample and relative/query identity checks.

The example compares scheme, IDNA-normalized hostname, effective port, path and query. Fragments do not change the destination page identity. Hostnames are case-insensitive; paths are not lowercased. A default HTTPS port is equivalent to an omitted port, but HTTP is not silently upgraded. Trailing slash differences and tracking parameters are left explicit instead of assuming that the server redirects them.

## Limits

This is a conservative teaching helper, not a browser URL parser or an SSRF/security boundary. It rejects whitespace, control characters, backslashes and user-info. If your policy accepts tracking queries, define that separately and retain the original href as evidence. Do not decode reserved path separators or follow a tracker merely because a parameter contains the desired domain.

A matched href does not prove that the response is successful, public, indexable, followed or endorsed. Preserve `rel` separately. Check redirects, response headers, crawler access and rendered page content with an appropriate read-only verifier. This tiny HTML parser reads supplied markup; it does not execute JavaScript and is not a general malformed-HTML recovery engine.

## Complete tested source

```python
"""Match a direct link's parsed destination, not a domain substring. No network access."""
from urllib.parse import urljoin, urlsplit
from html.parser import HTMLParser
import unittest

def identity(url):
    try:
        p=urlsplit(url)
        if p.scheme.lower() not in ('http','https') or not p.hostname:
            return None
        if p.username is not None or p.password is not None:
            return None
        host=p.hostname.encode('idna').decode('ascii').lower()
        port=p.port or (443 if p.scheme.lower()=='https' else 80)
        return p.scheme.lower(),host,port,p.path or '/',p.query
    except (ValueError,UnicodeError):
        return None

def direct_match(href,source,target):
    if not isinstance(href,str) or not href.strip(): return False
    # Reject controls, backslashes, and whitespace: browsers can repair these
    # differently from urllib. This finite teaching helper does not emulate browsers.
    if any(ord(c)<=32 or ord(c)==127 or c=='\\' for c in href): return False
    expected=identity(target)
    try: actual=identity(urljoin(source,href))
    except ValueError: return False
    return expected is not None and actual==expected

class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True);self.items=[];self.current=None
    def handle_starttag(self,tag,attrs):
        if tag=='a':
            a=dict(attrs);self.current=dict(href=a.get('href',''),rel=a.get('rel',''),text='')
    def handle_data(self,data):
        if self.current is not None:self.current['text']+=data
    def handle_endtag(self,tag):
        if tag=='a' and self.current is not None:
            self.current['text']=' '.join(self.current['text'].split())
            self.items.append(self.current);self.current=None

SOURCE='https://directory.example/guide/'
TARGET='https://publisher.example/play/'
CASES=(
 ('https://publisher.example/play/',True),
 ('https://PUBLISHER.EXAMPLE/play/',True),
 ('https://publisher.example:443/play/',True),
 ('https://publisher.example/play/#rules',True),
 ('//publisher.example/play/',True),
 ('https://publisher.example.evil.example/play/',False),
 ('https://publisher.example@evil.example/play/',False),
 ('https://user@publisher.example/play/',False),
 ('https://social.example/share?url=https://publisher.example/play/',False),
 ('https://social.example/publisher.example/play/',False),
 ('https://social.example/#https://publisher.example/play/',False),
 ('https://publisher.example:444/play/',False),
 ('http://publisher.example/play/',False),
 ('https://publisher.example/Play/',False),
 ('https://publisher.example/play',False),
 ('https://publisher.example/play/?mode=daily',False),
 ('/play/',False),
 ('javascript:open("https://publisher.example/play/")',False),
 ('mailto:hi@publisher.example',False),
 ('https://publisher.example:invalid/play/',False),
 ('https://publisher.example/play/%2F',False),
 ('https://publisher.example/play/\n',False),
 ('',False),
 (None,False),
)

class Checks(unittest.TestCase):
    def test_literal_destination_cases(self):
        for href,expected in CASES:
            with self.subTest(href=href):self.assertIs(direct_match(href,SOURCE,TARGET),expected)
    def test_real_anchor_not_shared_text(self):
        p=Links();p.feed('<a href="https://social.example/share?url=https://publisher.example/play/">Share</a>'
                        '<a href="https://publisher.example/play/" rel="nofollow"><strong>Official</strong> play link</a>')
        found=[a for a in p.items if direct_match(a['href'],SOURCE,TARGET)]
        self.assertEqual(len(found),1)
        self.assertEqual(found[0]['text'],'Official play link')
        self.assertEqual(found[0]['rel'],'nofollow')
    def test_relative_and_query_identity(self):
        self.assertTrue(direct_match('../play/','https://publisher.example/help/',TARGET))
        self.assertFalse(direct_match(TARGET,SOURCE,'javascript:alert(1)'))
        self.assertTrue(direct_match(TARGET+'?mode=daily',SOURCE,TARGET+'?mode=daily'))

if __name__=='__main__':unittest.main()
```
