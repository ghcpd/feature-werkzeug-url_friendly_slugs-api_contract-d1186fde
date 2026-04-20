from datetime import datetime
from urllib.parse import urlsplit

from couchdb.mapping import BooleanField
from couchdb.mapping import DateTimeField
from couchdb.mapping import Document
from couchdb.mapping import IntegerField
from couchdb.mapping import TextField

from .utils import get_random_uid
from .utils import is_safe_redirect_target
from .utils import slugify_url
from .utils import url_for

# Maximum allowed target URL length to prevent abuse
MAX_TARGET_LENGTH = 2048


class URL(Document):
    target = TextField()
    public = BooleanField()
    added = DateTimeField(default=datetime.utcnow())
    shorty_id = TextField(default=None)
    access_count = IntegerField(default=0)
    db = None

    @classmethod
    def load(cls, id):
        return super().load(URL.db, id)

    @classmethod
    def query(cls, code):
        return URL.db.query(code)

    def validate_target(self):
        """Validate the target URL for safety and correctness.

        Returns a tuple of (is_valid, error_message). Checks the URL length,
        scheme, and path safety to prevent open redirect attacks and path
        traversal through encoded characters.
        """
        if not self.target:
            return False, "Target URL is required"

        if len(self.target) > MAX_TARGET_LENGTH:
            return False, f"Target URL exceeds maximum length of {MAX_TARGET_LENGTH}"

        parts = urlsplit(self.target)

        if not parts.scheme or not parts.netloc:
            return False, "Target URL must include scheme and host"

        if not is_safe_redirect_target(self.target):
            return False, "Target URL contains potentially unsafe path components"

        return True, None

    @property
    def normalized_target(self):
        """Return the target URL with normalized path components."""
        parts = urlsplit(self.target)
        return parts.geturl()

    def store(self):
        is_valid, error = self.validate_target()
        if not is_valid:
            raise ValueError(f"Cannot store URL: {error}")

        if getattr(self._data, "id", None) is None:
            new_id = self.shorty_id if self.shorty_id else None
            while 1:
                id = new_id if new_id else get_random_uid()
                try:
                    docid = URL.db.resource.put(content=self._data, path=f"/{id}/")[
                        "id"
                    ]
                except Exception:
                    continue
                if docid:
                    break
            self._data = URL.db.get(docid)
        else:
            super().store(URL.db)
        return self

    def record_access(self):
        """Increment the access counter for this URL."""
        self.access_count = (self.access_count or 0) + 1
        return self.store()

    @property
    def slug(self):
        """Return a URL-friendly slug derived from the target URL's path.

        Uses werkzeug's secure_filename to generate a safe, hyphenated
        slug from the last path component of the target URL.
        """
        if not self.target:
            return None
        parts = urlsplit(self.target)
        path = parts.path.rstrip("/")
        if not path:
            return slugify_url(parts.netloc)
        last_segment = path.rsplit("/", 1)[-1]
        return slugify_url(last_segment) if last_segment else None

    @property
    def short_url(self):
        return url_for("link", uid=self.id, _external=True)

    @property
    def is_popular(self):
        """A URL is considered popular if accessed more than 100 times."""
        return (self.access_count or 0) > 100

    def __repr__(self):
        count = self.access_count or 0
        return f"<URL {self.id!r} (accessed {count} times)>"
