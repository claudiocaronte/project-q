"""Bounded seed-based peer discovery; never automatically trust advertised peers."""
from public_peers import PeerBook, verify_record

class Discovery:
    def __init__(self, *, allow_private=False, max_peers=128):
        self.book = PeerBook(allow_private=allow_private, max_peers=max_peers)
    def ingest(self, records, *, max_batch=32):
        if not isinstance(records, list) or len(records)>max_batch: raise ValueError('invalid discovery batch')
        accepted=0
        for record in records:
            try:
                self.book.add(record)
                accepted+=1
            except (ValueError, TypeError, KeyError):
                continue
        return accepted
    def candidates(self, limit=16):
        if type(limit) is not int or not 1<=limit<=32: raise ValueError('invalid limit')
        return sorted(self.book.snapshot(), key=lambda r:(r['peer_id'],r['endpoint']))[:limit]
