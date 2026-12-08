import base64
import hmac
import random

from passlib.apps import ldap_context
from passlib.exc import MissingBackendError, UnknownHashError

from twisted.internet import defer
from twisted.python.util import InsensitiveDict
from zope.interface import implementer

from ldaptor import interfaces, attributeset, delta
from ldaptor._encoder import WireStrAlias, to_bytes, get_strings
from ldaptor.protocols.ldap import distinguishedname, ldif, ldaperrors

from hashlib import sha1


def sshaDigest(passphrase, salt=None):
    """
    Return the salted SHA for `passphrase` which is passed as bytes.
    """
    if salt is None:
        salt = ""
        for i in range(8):
            salt += chr(random.randint(0, 127))
        salt = salt.encode("ascii")

    s = sha1()
    s.update(passphrase)
    s.update(salt)
    encoded = base64.encodebytes(s.digest() + salt).rstrip()
    crypt = b"{SSHA}" + encoded
    return crypt


def _checkPassword(password, stored):
    """
    Check a password against a stored password value in any of the
    LDAP {SCHEME} formats passlib knows ({SSHA}, {SSHA256}, {SSHA512},
    {SHA}, {MD5}, {SMD5}, {CRYPT}...) or plaintext, in constant time.
    """
    if stored.startswith(b"{SSHA}"):
        # ponytail: own check, since passlib rejects the <4 byte salts
        # setPassword(salt=...) has always allowed.
        try:
            salt = base64.decodebytes(stored[len(b"{SSHA}") :])[20:]
        except ValueError:
            return False
        return hmac.compare_digest(sshaDigest(password, salt), stored)
    try:
        return ldap_context.verify(password, stored)
    except UnknownHashError:
        # Unrecognised {PREFIX}: treat the value as plaintext, as before.
        return hmac.compare_digest(password, stored)
    except (ValueError, MissingBackendError):
        # Malformed hash, or e.g. {CRYPT}$2b$ without the bcrypt package.
        return False


@implementer(interfaces.ILDAPEntry)
class BaseLDAPEntry(WireStrAlias):
    dn = None
    _object_class_keys = set(get_strings("objectClass"))
    _object_class_lower_keys = set(get_strings("objectclass"))
    #: Attribute holding the password (or hash) checked by bind and
    #: written by setPassword.
    passwordAttribute = "userPassword"

    def __init__(self, dn, attributes={}):
        """

        Initialize the object.

        @param dn: Distinguished Name of the object, as a string.

        @param attributes: Attributes of the object. A dictionary of
        attribute types to list of attribute values.

        """
        self._attributes = InsensitiveDict()
        self.dn = distinguishedname.DistinguishedName(dn)

        for k, vs in attributes.items():
            if k not in self._attributes:
                self._attributes[k] = []
            self._attributes[k].extend(vs)

        for k, vs in self._attributes.items():
            self._attributes[k] = self.buildAttributeSet(k, vs)

    def buildAttributeSet(self, key, values):
        return attributeset.LDAPAttributeSet(key, values)

    def __getitem__(self, key):
        for k in get_strings(key):
            if k in self._attributes:
                return self._attributes[k]
        raise KeyError(key)

    def get(self, key, default=None):
        for k in get_strings(key):
            if k in self._attributes:
                return self._attributes[k]
        return default

    def has_key(self, key):
        for k in get_strings(key):
            if k in self._attributes:
                return True
        return False

    def __contains__(self, key):
        return self.has_key(key)

    def __iter__(self):
        yield from self._attributes.iterkeys()

    def keys(self):
        a = []
        for key in self._object_class_keys:
            if key in self._attributes:
                a.append(key)
        l = list(self._attributes.keys())
        l.sort(key=to_bytes)
        for key in l:
            if key.lower() not in self._object_class_lower_keys:
                a.append(key)
        return a

    def items(self):
        a = []

        for key in self._object_class_keys:
            objectClasses = list(self._attributes.get(key, []))
            objectClasses.sort(key=to_bytes)
            if objectClasses:
                a.append((key, objectClasses))

        l = list(self._attributes.items())
        l.sort(key=lambda x: to_bytes(x[0]))
        for key, values in l:
            if key.lower() not in self._object_class_lower_keys:
                vs = list(values)
                vs.sort()
                a.append((key, vs))

        return a

    def toWire(self):
        a = []

        for key in self._object_class_keys:
            objectClasses = list(self._attributes.get(key, []))
            objectClasses.sort(key=to_bytes)
            a.append((key, objectClasses))

        items_gen = ((key, self[key]) for key in self)
        items = sorted(items_gen, key=lambda x: to_bytes(x[0]))
        for key, values in items:
            if key.lower() not in self._object_class_lower_keys:
                vs = list(values)
                vs.sort()
                a.append((key, vs))
        return ldif.asLDIF(self.dn.getText(), a)

    def getLDIF(self):
        return self.toWire().decode("utf-8")

    def __eq__(self, other):
        if not isinstance(other, BaseLDAPEntry):
            return NotImplemented
        if self.dn != other.dn:
            return 0

        my = sorted((key for key in self), key=to_bytes)
        its = sorted((key for key in other), key=to_bytes)
        if my != its:
            return 0
        for key in my:
            myAttr = self[key]
            itsAttr = other[key]
            if myAttr != itsAttr:
                return 0
        return 1

    def __ne__(self, other):
        return not self == other

    def __len__(self):
        return len(self.keys())

    def __bool__(self):
        return True

    def __nonzero__(self):
        return self.__bool__()

    def __repr__(self):
        keys = sorted((key for key in self), key=to_bytes)
        a = []
        for key in keys:
            a.append(f"{repr(key)}: {repr(list(self[key]))}")
        attributes = ", ".join(a)
        dn = self.dn.getText()
        return f"{self.__class__.__name__}({repr(dn)}, {{{attributes}}})"

    def diff(self, other):
        """
        Compute differences between this and another LDAP entry.

        @param other: An LDAPEntry to compare to.

        @return: None if equal, otherwise a ModifyOp that would make
        this entry look like other.
        """
        assert self.dn == other.dn
        if self == other:
            return None

        r = []

        myKeys = {*self}
        otherKeys = {*other}

        addedKeys = list(otherKeys - myKeys)
        addedKeys.sort(key=to_bytes)  # for reproducability only
        for added in addedKeys:
            r.append(delta.Add(added, other[added]))

        deletedKeys = list(myKeys - otherKeys)
        deletedKeys.sort(key=to_bytes)  # for reproducability only
        for deleted in deletedKeys:
            r.append(delta.Delete(deleted, self[deleted]))

        sharedKeys = list(myKeys & otherKeys)
        sharedKeys.sort(key=to_bytes)  # for reproducability only
        for shared in sharedKeys:

            addedValues = list(other[shared] - self[shared])
            if addedValues:
                addedValues.sort(key=to_bytes)  # for reproducability only
                r.append(delta.Add(shared, addedValues))

            deletedValues = list(self[shared] - other[shared])
            if deletedValues:
                deletedValues.sort(key=to_bytes)  # for reproducability only
                r.append(delta.Delete(shared, deletedValues))

        return delta.ModifyOp(dn=self.dn, modifications=r)

    def bind(self, password):
        return defer.maybeDeferred(self._bind, password)

    def _bind(self, password):
        password = to_bytes(password)
        for digest in self.get(self.passwordAttribute, ()):
            if _checkPassword(password, to_bytes(digest)):
                return self
        raise ldaperrors.LDAPInvalidCredentials()

    def hasMember(self, dn):
        for memberDN in self.get("member", []):
            if memberDN == dn:
                return True
        return False

    def __hash__(self):
        # FIXME:https://github.com/twisted/ldaptor/issues/101
        # The hash should take into consideration any attribute used to
        # decide the equality.
        return hash(self.dn)


@implementer(interfaces.IEditableLDAPEntry)
class EditableLDAPEntry(BaseLDAPEntry):
    def __setitem__(self, key, value):
        new = self.buildAttributeSet(key, value)
        self._attributes[key] = new

    def __delitem__(self, key):
        del self._attributes[key]

    def undo(self):
        raise NotImplementedError()

    def commit(self):
        raise NotImplementedError()

    def move(self, newDN, deleteOldRDN=True):
        raise NotImplementedError()

    def delete(self):
        raise NotImplementedError()

    #: passlib scheme used by setPassword, e.g. "ldap_salted_sha512" or
    #: "ldap_bcrypt"; any of passlib.apps.ldap_context.schemes().
    passwordScheme = "ldap_salted_sha1"

    def setPassword(self, newPasswd, salt=None):
        """
        Update the password for the entry with a new password passed as
        bytes, hashed with C{passwordScheme}. Passing C{salt} (bytes)
        keeps the old behaviour of a {SSHA} hash with that salt.
        """
        if salt is not None:
            crypt = sshaDigest(newPasswd, salt)
        else:
            crypt = ldap_context.handler(self.passwordScheme).hash(newPasswd)
            crypt = crypt.encode("ascii")
        # Drop the attribute under either key type (str or bytes) so the
        # new value doesn't end up next to the old one.
        for key in get_strings(self.passwordAttribute):
            if key in self._attributes:
                del self._attributes[key]
        self[self.passwordAttribute] = [crypt]
