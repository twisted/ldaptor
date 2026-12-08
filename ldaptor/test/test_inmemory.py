"""
Test cases for ldaptor.inmemory module.
"""

from io import BytesIO

from twisted.trial import unittest

from ldaptor import inmemory, delta, testutil
from ldaptor._encoder import to_unicode
from ldaptor.protocols import pureldap
from ldaptor.protocols.ldap import distinguishedname, ldaperrors


class SubclassEntry(inmemory.ReadOnlyInMemoryLDAPEntry):
    pass


class TestInMemoryDatabase(unittest.TestCase):
    def setUp(self):
        self.root = inmemory.ReadOnlyInMemoryLDAPEntry(
            dn=distinguishedname.DistinguishedName("dc=example,dc=com")
        )
        self.meta = self.root.addChild(
            rdn="ou=metasyntactic",
            attributes={
                "objectClass": ["a", "b"],
                "ou": ["metasyntactic"],
            },
        )
        self.foo = self.meta.addChild(
            rdn="cn=foo",
            attributes={
                "objectClass": ["a", "b"],
                "cn": ["foo"],
            },
        )
        self.bar = self.meta.addChild(
            rdn="cn=bar",
            attributes={
                "objectClass": ["a", "b"],
                "cn": ["bar"],
            },
        )

        self.empty = self.root.addChild(
            rdn="ou=empty",
            attributes={
                "objectClass": ["a", "b"],
                "ou": ["empty"],
            },
        )

        self.oneChild = self.root.addChild(
            rdn="ou=oneChild",
            attributes={
                "objectClass": ["a", "b"],
                "ou": ["oneChild"],
            },
        )
        self.theChild = self.oneChild.addChild(
            rdn="cn=theChild",
            attributes={
                "objectClass": ["a", "b"],
                "cn": ["theChild"],
            },
        )

    def test_children_empty(self):
        d = self.empty.children()
        d.addCallback(lambda actual: self.assertCountEqual(actual, []))
        return d

    def test_children_oneChild(self):
        d = self.oneChild.children()

        def cb(children):
            self.assertEqual(len(children), 1)
            got = [e.dn for e in children]
            want = [
                distinguishedname.DistinguishedName(
                    "cn=theChild,ou=oneChild,dc=example,dc=com"
                )
            ]
            got.sort()
            want.sort()
            self.assertCountEqual(got, want)

        d.addCallback(cb)
        return d

    def test_children_repeat(self):
        """Test that .children() returns a copy of the data so that modifying it does not affect behaviour."""
        d = self.oneChild.children()

        def cb1(children1):
            self.assertEqual(len(children1), 1)

            children1.pop()

            d = self.oneChild.children()
            return d

        d.addCallback(cb1)

        def cb2(children2):
            self.assertEqual(len(children2), 1)

        d.addCallback(cb2)
        return d

    def test_children_twoChildren(self):
        d = self.meta.children()

        def cb(children):
            self.assertEqual(len(children), 2)
            want = [
                distinguishedname.DistinguishedName(
                    "cn=foo,ou=metasyntactic,dc=example,dc=com"
                ),
                distinguishedname.DistinguishedName(
                    "cn=bar,ou=metasyntactic,dc=example,dc=com"
                ),
            ]
            got = [e.dn for e in children]
            self.assertCountEqual(got, want)

        d.addCallback(cb)
        return d

    def test_addChild(self):
        self.empty.addChild(
            rdn="a=b",
            attributes={
                "objectClass": ["a", "b"],
                "a": "b",
            },
        )
        d = self.empty.children()

        def cb(children):
            self.assertEqual(len(children), 1)
            got = [e.dn for e in children]
            want = [
                distinguishedname.DistinguishedName("a=b,ou=empty,dc=example,dc=com"),
            ]
            got.sort()
            want.sort()
            self.assertCountEqual(got, want)

        d.addCallback(cb)
        return d

    def test_addChild_Exists(self):
        self.assertRaises(
            ldaperrors.LDAPEntryAlreadyExists,
            self.meta.addChild,
            rdn="cn=foo",
            attributes={
                "objectClass": ["a"],
                "cn": "foo",
            },
        )

    def test_addChild_subclass(self):
        """
        Adding child to ReadOnlyInMemoryLDAPEntry subclass instance
        creates entry of the same class
        """
        entry = SubclassEntry(dn="dc=example,dc=com")
        child = entry.addChild(rdn="ou=empty", attributes={"objectClass": ["a"]})
        self.assertIsInstance(child, SubclassEntry)

    def test_parent(self):
        self.assertEqual(self.foo.parent(), self.meta)
        self.assertEqual(self.meta.parent(), self.root)
        self.assertEqual(self.root.parent(), None)

    def test_subtree_empty(self):
        d = self.empty.subtree()

        def cb(entries):
            self.assertEqual(len(entries), 1)

        d.addCallback(cb)
        return d

    def test_subtree_oneChild(self):
        d = self.oneChild.subtree()
        d.addCallback(
            lambda actual: self.assertCountEqual(
                actual,
                [
                    self.oneChild,
                    self.theChild,
                ],
            )
        )
        return d

    def test_subtree_oneChild_cb(self):
        got = []
        d = self.oneChild.subtree(got.append)
        d.addCallback(self.assertEqual, None)

        def cb(dummy):
            want = [
                self.oneChild,
                self.theChild,
            ]
            self.assertCountEqual(got, want)

        d.addCallback(cb)
        return d

    def test_subtree_many(self):
        d = self.root.subtree()

        def cb(results):
            got = results
            want = [
                self.root,
                self.oneChild,
                self.theChild,
                self.empty,
                self.meta,
                self.bar,
                self.foo,
            ]
            self.assertCountEqual(got, want)

        d.addCallback(cb)
        return d

    def test_subtree_many_cb(self):
        got = []
        d = self.root.subtree(callback=got.append)

        def cb(r):
            self.assertEqual(r, None)

            want = [
                self.root,
                self.oneChild,
                self.theChild,
                self.empty,
                self.meta,
                self.bar,
                self.foo,
            ]
            self.assertCountEqual(got, want)

        d.addCallback(cb)
        return d

    def test_lookup_fail(self):
        dn = distinguishedname.DistinguishedName(
            "cn=thud,ou=metasyntactic,dc=example,dc=com"
        )
        d = self.root.lookup(dn)

        def eb(fail):
            fail.trap(ldaperrors.LDAPNoSuchObject)
            self.assertEqual(fail.value.message, dn)

        d.addCallbacks(testutil.mustRaise, eb)
        return d

    def test_lookup_fail_outOfTree(self):
        dn = distinguishedname.DistinguishedName("dc=invalid")
        d = self.root.lookup(dn)

        def eb(fail):
            fail.trap(ldaperrors.LDAPNoSuchObject)
            self.assertEqual(fail.value.message, dn)

        d.addCallbacks(testutil.mustRaise, eb)
        return d

    def test_lookup_deep_dn(self):
        """Entry lookup with a DN instance returns entry instance with this DN"""
        dn = distinguishedname.DistinguishedName(
            "cn=bar,ou=metasyntactic,dc=example,dc=com"
        )
        d = self.root.lookup(dn)
        d.addCallback(self.assertEqual, self.bar)
        return d

    def test_lookup_deep_str(self):
        """Entry lookup with a DN as a string returns entry instance with this DN"""
        d = self.root.lookup("cn=bar,ou=metasyntactic,dc=example,dc=com")
        d.addCallback(self.assertEqual, self.bar)
        return d

    def test_delete_root(self):
        newRoot = inmemory.ReadOnlyInMemoryLDAPEntry(
            dn=distinguishedname.DistinguishedName("dc=example,dc=com")
        )
        d = newRoot.delete()

        def eb(fail):
            fail.trap(inmemory.LDAPCannotRemoveRootError)

        d.addCallbacks(testutil.mustRaise, eb)
        return d

    def test_delete_nonLeaf(self):
        d = self.meta.delete()

        def eb(fail):
            fail.trap(ldaperrors.LDAPNotAllowedOnNonLeaf)

        d.addCallbacks(testutil.mustRaise, eb)
        return d

    def test_delete(self):
        d = self.foo.delete()
        d.addCallback(self.assertEqual, self.foo)
        d.addCallback(lambda _: self.meta.children())
        d.addCallback(lambda actual: self.assertCountEqual(actual, [self.bar]))
        return d

    def test_deleteChild(self):
        d = self.meta.deleteChild("cn=bar")
        d.addCallback(self.assertEqual, self.bar)
        d.addCallback(lambda _: self.meta.children())
        d.addCallback(lambda actual: self.assertCountEqual(actual, [self.foo]))
        return d

    def test_deleteChild_NonExisting(self):
        d = self.root.deleteChild("cn=not-exist")

        def eb(fail):
            fail.trap(ldaperrors.LDAPNoSuchObject)

        d.addCallbacks(testutil.mustRaise, eb)
        return d

    def test_setPassword(self):
        self.foo.setPassword(b"s3krit", salt=b"\xf2\x4a")
        self.assertEqual(
            self.foo["userPassword"], [b"{SSHA}0n/Iw1NhUOKyaI9gm9v5YsO3ZInySg=="]
        )

    def test_setPassword_scheme(self):
        """passwordScheme picks the hash setPassword writes (#36)."""
        self.foo.passwordScheme = "ldap_salted_sha512"
        self.foo.setPassword(b"s3krit")
        (stored,) = self.foo["userPassword"]
        self.assertTrue(stored.startswith(b"{SSHA512}"))
        self.successResultOf(self.foo.bind(b"s3krit"))

    def test_passwordAttribute(self):
        """passwordAttribute picks where bind and setPassword look (#36)."""
        self.foo.passwordAttribute = "secretHash"
        self.foo.setPassword(b"s3krit")
        self.assertIn("secretHash", self.foo)
        self.assertNotIn("userPassword", self.foo)
        self.successResultOf(self.foo.bind(b"s3krit"))

    def test_setPassword_replacesBytesKey(self):
        """
        setPassword replaces a password stored under a bytes key instead
        of adding a second attribute next to it.
        """
        self.foo[b"userPassword"] = [b"old"]
        self.foo.setPassword(b"s3krit")
        self.assertEqual(
            [k for k in self.foo.keys() if to_unicode(k) == "userPassword"],
            ["userPassword"],
        )
        self.successResultOf(self.foo.bind(b"s3krit"))
        self.failureResultOf(self.foo.bind(b"old"), ldaperrors.LDAPInvalidCredentials)

    def test_setPassword_noSalt(self):
        self.foo.setPassword(b"s3krit")
        self.assertTrue("userPassword" in self.foo)
        d = self.foo.bind(b"s3krit")
        d.addCallback(self.assertIdentical, self.foo)
        d.addCallback(lambda _: self.foo.bind(b"s4krit"))

        def eb(fail):
            fail.trap(ldaperrors.LDAPInvalidCredentials)

        d.addCallbacks(testutil.mustRaise, eb)
        return d

    def testSearch_withCallback(self):
        got = []
        d = self.root.search(filterText="(|(cn=foo)(cn=bar))", callback=got.append)

        def cb(r):
            self.assertEqual(r, None)

            want = [
                self.bar,
                self.foo,
            ]
            self.assertCountEqual(got, want)

        d.addCallback(cb)
        return d

    def testSearch_withoutCallback(self):
        d = self.root.search(filterText="(|(cn=foo)(cn=bar))")
        d.addCallback(
            lambda actual: self.assertCountEqual(
                actual,
                [
                    self.bar,
                    self.foo,
                ],
            )
        )
        return d

    def testSearch_sizeLimit_truncatesResults(self):
        """
        A search with sizeLimit=N returns at most N entries. Previously
        sizeLimit was silently ignored (#234).
        """
        d = self.root.search(filterText="(|(cn=foo)(cn=bar))", sizeLimit=1)
        d.addCallback(lambda actual: self.assertEqual(len(actual), 1))
        return d

    def testSearch_sizeLimitZero_returnsAll(self):
        """sizeLimit=0 means no limit (LDAP convention)."""
        d = self.root.search(filterText="(|(cn=foo)(cn=bar))", sizeLimit=0)
        d.addCallback(lambda actual: self.assertEqual(len(actual), 2))
        return d

    def test_move_noChildren_sameSuperior(self):
        d = self.empty.move("ou=moved,dc=example,dc=com")

        def getChildren(dummy):
            return self.root.children()

        d.addCallback(getChildren)
        d.addCallback(
            lambda actual: self.assertCountEqual(
                actual,
                [
                    self.meta,
                    inmemory.ReadOnlyInMemoryLDAPEntry(
                        dn="ou=moved,dc=example,dc=com",
                        attributes={
                            "objectClass": ["a", "b"],
                            "ou": ["moved"],
                        },
                    ),
                    self.oneChild,
                ],
            )
        )
        return d

    def test_move_children_sameSuperior(self):
        d = self.meta.move("ou=moved,dc=example,dc=com")

        def getChildren(dummy):
            return self.root.children()

        d.addCallback(getChildren)
        d.addCallback(
            lambda actual: self.assertCountEqual(
                actual,
                [
                    inmemory.ReadOnlyInMemoryLDAPEntry(
                        dn="ou=moved,dc=example,dc=com",
                        attributes={
                            "objectClass": ["a", "b"],
                            "ou": ["moved"],
                        },
                    ),
                    self.empty,
                    self.oneChild,
                ],
            )
        )
        return d

    def test_move_noChildren_newSuperior(self):
        d = self.empty.move("ou=moved,ou=oneChild,dc=example,dc=com")

        def getChildren(dummy):
            return self.root.children()

        d.addCallback(getChildren)
        d.addCallback(
            lambda actual: self.assertCountEqual(
                actual,
                [
                    self.meta,
                    self.oneChild,
                ],
            )
        )

        def getChildren2(dummy):
            return self.oneChild.children()

        d.addCallback(getChildren2)
        d.addCallback(
            lambda actual: self.assertCountEqual(
                actual,
                [
                    self.theChild,
                    inmemory.ReadOnlyInMemoryLDAPEntry(
                        dn="ou=moved,ou=oneChild,dc=example,dc=com",
                        attributes={
                            "objectClass": ["a", "b"],
                            "ou": ["moved"],
                        },
                    ),
                ],
            )
        )
        return d

    def test_move_children_newSuperior(self):
        d = self.meta.move("ou=moved,ou=oneChild,dc=example,dc=com")

        def getChildren(dummy):
            return self.root.children()

        d.addCallback(getChildren)
        d.addCallback(
            lambda actual: self.assertCountEqual(
                actual,
                [
                    self.empty,
                    self.oneChild,
                ],
            )
        )

        def getChildren2(dummy):
            return self.oneChild.children()

        d.addCallback(getChildren2)
        d.addCallback(
            lambda actual: self.assertCountEqual(
                actual,
                [
                    self.theChild,
                    inmemory.ReadOnlyInMemoryLDAPEntry(
                        dn="ou=moved,ou=oneChild,dc=example,dc=com",
                        attributes={
                            "objectClass": ["a", "b"],
                            "ou": ["moved"],
                        },
                    ),
                ],
            )
        )
        return d

    def test_commit(self):
        """ReadOnlyInMemoryLDAPEntry.commit() succeeds immediately."""
        self.meta["foo"] = ["bar"]
        d = self.meta.commit()
        self.assertTrue(d.called)


class FromLDIF(unittest.TestCase):
    def test_single(self):
        ldif = BytesIO(b"""\
dn: cn=foo,dc=example,dc=com
objectClass: a
objectClass: b
aValue: a
aValue: b
bValue: c

""")
        d = inmemory.fromLDIFFile(ldif)

        def cb1(db):
            self.assertEqual(
                db.dn, distinguishedname.DistinguishedName("cn=foo,dc=example,dc=com")
            )
            return db.children()

        d.addCallback(cb1)
        d.addCallback(self.assertEqual, [])
        return d

    def test_two(self):
        ldif = BytesIO(b"""\
dn: dc=example,dc=com
objectClass: dcObject
dc: example

dn: cn=foo,dc=example,dc=com
objectClass: a
cn: foo

""")
        d = inmemory.fromLDIFFile(ldif)

        def cb1(db):
            self.assertEqual(
                db.dn, distinguishedname.DistinguishedName("dc=example,dc=com")
            )
            return db.subtree()

        d.addCallback(cb1)

        def cb2(children):
            self.assertEqual(len(children), 2)
            want = [
                distinguishedname.DistinguishedName("dc=example,dc=com"),
                distinguishedname.DistinguishedName("cn=foo,dc=example,dc=com"),
            ]
            got = [e.dn for e in children]
            self.assertCountEqual(got, want)

        d.addCallback(cb2)
        return d

    def test_missingNode(self):
        ldif = BytesIO(b"""\
dn: dc=example,dc=com
objectClass: dcObject
dc: example

dn: cn=foo,ou=nonexisting,dc=example,dc=com
objectClass: a
cn: foo

""")
        d = inmemory.fromLDIFFile(ldif)

        def eb(fail):
            fail.trap(ldaperrors.LDAPNoSuchObject)
            self.assertEqual(
                fail.value.toWire(), b"noSuchObject: ou=nonexisting,dc=example,dc=com"
            )

        d.addCallbacks(testutil.mustRaise, eb)
        return d


class TestDiff(unittest.TestCase):
    def testNoChange(self):
        a = inmemory.ReadOnlyInMemoryLDAPEntry(
            "dc=example,dc=com",
            {
                "dc": ["example"],
            },
        )
        b = inmemory.ReadOnlyInMemoryLDAPEntry(
            "dc=example,dc=com",
            {
                "dc": ["example"],
            },
        )
        d = a.diffTree(b)
        d.addCallback(self.assertEqual, [])
        return d

    def testRootChange_Add(self):
        a = inmemory.ReadOnlyInMemoryLDAPEntry(
            "dc=example,dc=com",
            {
                "dc": ["example"],
            },
        )
        b = inmemory.ReadOnlyInMemoryLDAPEntry(
            "dc=example,dc=com",
            {
                "dc": ["example"],
                "foo": ["bar"],
            },
        )
        d = a.diffTree(b)
        d.addCallback(
            self.assertEqual,
            [
                delta.ModifyOp(
                    "dc=example,dc=com",
                    [
                        delta.Add("foo", ["bar"]),
                    ],
                ),
            ],
        )
        return d

    def testChildChange_Add(self):
        a = inmemory.ReadOnlyInMemoryLDAPEntry(
            "dc=example,dc=com",
            {
                "dc": ["example"],
            },
        )
        a.addChild(
            "cn=foo",
            {
                "cn": ["foo"],
            },
        )
        b = inmemory.ReadOnlyInMemoryLDAPEntry(
            "dc=example,dc=com",
            {
                "dc": ["example"],
            },
        )
        b.addChild(
            "cn=foo",
            {
                "cn": ["foo"],
                "foo": ["bar"],
            },
        )
        d = a.diffTree(b)
        d.addCallback(
            self.assertEqual,
            [
                delta.ModifyOp(
                    "cn=foo,dc=example,dc=com",
                    [
                        delta.Add("foo", ["bar"]),
                    ],
                ),
            ],
        )
        return d

    def testAddChild(self):
        a = inmemory.ReadOnlyInMemoryLDAPEntry(
            dn=distinguishedname.DistinguishedName("dc=example,dc=com")
        )
        b = inmemory.ReadOnlyInMemoryLDAPEntry(
            dn=distinguishedname.DistinguishedName("dc=example,dc=com")
        )

        foo = b.addChild(
            rdn="cn=foo",
            attributes={
                "objectClass": ["a", "b"],
                "cn": ["foo"],
            },
        )
        bar = b.addChild(
            rdn="cn=bar",
            attributes={
                "objectClass": ["a", "b"],
                "cn": ["bar"],
            },
        )

        d = a.diffTree(b)
        d.addCallback(
            self.assertEqual,
            [
                delta.AddOp(bar),
                delta.AddOp(foo),
            ],
        )
        return d

    def testAddSubtree(self):
        a = inmemory.ReadOnlyInMemoryLDAPEntry(
            dn=distinguishedname.DistinguishedName("dc=example,dc=com")
        )
        b = inmemory.ReadOnlyInMemoryLDAPEntry(
            dn=distinguishedname.DistinguishedName("dc=example,dc=com")
        )

        foo = b.addChild(
            rdn="ou=foo",
            attributes={
                "objectClass": ["a", "b"],
                "ou": ["foo"],
            },
        )
        baz = foo.addChild(
            rdn="cn=baz",
            attributes={
                "objectClass": ["a", "b"],
                "cn": ["baz"],
            },
        )
        bar = b.addChild(
            rdn="cn=bar",
            attributes={
                "objectClass": ["a", "b"],
                "cn": ["bar"],
            },
        )

        d = a.diffTree(b)
        d.addCallback(
            self.assertEqual,
            [
                delta.AddOp(bar),
                delta.AddOp(foo),
                delta.AddOp(baz),
            ],
        )
        return d

    def testDeleteChild(self):
        a = inmemory.ReadOnlyInMemoryLDAPEntry(
            dn=distinguishedname.DistinguishedName("dc=example,dc=com")
        )
        b = inmemory.ReadOnlyInMemoryLDAPEntry(
            dn=distinguishedname.DistinguishedName("dc=example,dc=com")
        )

        foo = a.addChild(
            rdn="cn=foo",
            attributes={
                "objectClass": ["a", "b"],
                "cn": ["foo"],
            },
        )
        bar = a.addChild(
            rdn="cn=bar",
            attributes={
                "objectClass": ["a", "b"],
                "cn": ["bar"],
            },
        )

        d = a.diffTree(b)
        d.addCallback(
            self.assertEqual,
            [
                delta.DeleteOp(bar),
                delta.DeleteOp(foo),
            ],
        )
        return d

    def testDeleteSubtree(self):
        a = inmemory.ReadOnlyInMemoryLDAPEntry(
            dn=distinguishedname.DistinguishedName("dc=example,dc=com")
        )
        b = inmemory.ReadOnlyInMemoryLDAPEntry(
            dn=distinguishedname.DistinguishedName("dc=example,dc=com")
        )

        foo = a.addChild(
            rdn="ou=foo",
            attributes={
                "objectClass": ["a", "b"],
                "ou": ["foo"],
            },
        )
        baz = foo.addChild(
            rdn="cn=baz",
            attributes={
                "objectClass": ["a", "b"],
                "cn": ["baz"],
            },
        )
        bar = a.addChild(
            rdn="cn=bar",
            attributes={
                "objectClass": ["a", "b"],
                "cn": ["bar"],
            },
        )

        d = a.diffTree(b)
        d.addCallback(
            self.assertEqual,
            [
                delta.DeleteOp(bar),
                delta.DeleteOp(baz),
                delta.DeleteOp(foo),
            ],
        )
        return d


class AsyncChildrenEntry(inmemory.ReadOnlyInMemoryLDAPEntry):
    """
    An entry whose ``children`` returns a Deferred that fires later, so the
    surrounding subtree walk is genuinely asynchronous (issue #62).
    """

    def children(self, callback=None):
        from twisted.internet import defer as _defer

        self.pending = _defer.Deferred()
        base = inmemory.ReadOnlyInMemoryLDAPEntry
        self.pending.addCallback(lambda _: base.children(self, callback=callback))
        return self.pending


class TestSearchAsync(unittest.TestCase):
    def test_search_waitsForAsyncIterator(self):
        """
        SearchByTreeWalkingMixin.search must return a Deferred that fires
        only after the underlying subtree iterator's Deferred has fired.
        Previously the iterator's Deferred was discarded, so asynchronous
        back ends silently returned an empty result set.
        """
        root = AsyncChildrenEntry(
            dn=distinguishedname.DistinguishedName("dc=example,dc=com"),
            attributes={"objectClass": ["a"], "dc": ["example"]},
        )
        root.addChild(
            rdn="cn=foo",
            attributes={"objectClass": ["a"], "cn": ["foo"]},
        )

        d = root.search()
        fired = []
        d.addCallback(fired.append)

        self.assertEqual(fired, [], "search Deferred fired before children")
        root.pending.callback(None)
        self.assertEqual(len(fired), 1)
        dns = [str(e.dn) for e in fired[0]]
        self.assertIn("dc=example,dc=com", dns)
        self.assertIn("cn=foo,dc=example,dc=com", dns)


class TestDerefAliases(unittest.TestCase):
    """
    search() honours derefAliases (RFC 4511 section 4.5.1.3) (#61).

    dc=example,dc=com
      ou=people
        cn=alice
      ou=links
        cn=bob      alias -> cn=alice,ou=people
        cn=self     alias -> ou=links (points back at its own parent)
      ou=peopleLink alias -> ou=people
    """

    def setUp(self):
        self.root = inmemory.ReadOnlyInMemoryLDAPEntry(
            dn=distinguishedname.DistinguishedName("dc=example,dc=com")
        )
        people = self.root.addChild("ou=people", {"objectClass": ["ou"]})
        people.addChild("cn=alice", {"objectClass": ["person"], "cn": ["alice"]})
        self.links = self.root.addChild("ou=links", {"objectClass": ["ou"]})
        self.links.addChild("cn=bob", self._alias("cn=alice,ou=people"))
        self.links.addChild("cn=self", self._alias("ou=links"))
        self.peopleLink = self.root.addChild("ou=peopleLink", self._alias("ou=people"))

    @staticmethod
    def _alias(target):
        return {
            "objectClass": ["alias", "extensibleObject"],
            "aliasedObjectName": [target + ",dc=example,dc=com"],
        }

    def _dns(self, base, deref, scope=pureldap.LDAP_SCOPE_wholeSubtree):
        d = base.search(filterText="(objectClass=*)", scope=scope, derefAliases=deref)
        return self.successResultOf(
            d.addCallback(lambda r: [e.dn.getText() for e in r])
        )

    def test_never(self):
        """By default aliases are returned as themselves."""
        dns = self._dns(self.links, pureldap.LDAP_DEREF_neverDerefAliases)
        self.assertCountEqual(
            dns,
            [
                "ou=links,dc=example,dc=com",
                "cn=bob,ou=links,dc=example,dc=com",
                "cn=self,ou=links,dc=example,dc=com",
            ],
        )

    def test_inSearching(self):
        """
        Aliases found while searching are replaced by their targets; an
        alias back to the base doesn't duplicate or loop.
        """
        dns = self._dns(self.links, pureldap.LDAP_DEREF_derefInSearching)
        self.assertCountEqual(
            dns,
            [
                "ou=links,dc=example,dc=com",
                "cn=alice,ou=people,dc=example,dc=com",
            ],
        )

    def test_inSearching_wholeSubtreeFollowsTarget(self):
        """With wholeSubtree the search continues under the target."""
        dns = self._dns(self.root, pureldap.LDAP_DEREF_derefInSearching)
        self.assertNotIn("ou=peopleLink,dc=example,dc=com", dns)
        self.assertEqual(dns.count("cn=alice,ou=people,dc=example,dc=com"), 1)

    def test_inSearching_baseNotDereferenced(self):
        dns = self._dns(
            self.peopleLink,
            pureldap.LDAP_DEREF_derefInSearching,
            scope=pureldap.LDAP_SCOPE_baseObject,
        )
        self.assertEqual(dns, ["ou=peopleLink,dc=example,dc=com"])

    def test_findingBaseObj(self):
        """The base alias is followed, but aliases below it are not."""
        dns = self._dns(self.peopleLink, pureldap.LDAP_DEREF_derefFindingBaseObj)
        self.assertCountEqual(
            dns,
            [
                "ou=people,dc=example,dc=com",
                "cn=alice,ou=people,dc=example,dc=com",
            ],
        )

    def test_always_singleLevel(self):
        dns = self._dns(
            self.links,
            pureldap.LDAP_DEREF_derefAlways,
            scope=pureldap.LDAP_SCOPE_singleLevel,
        )
        self.assertCountEqual(
            dns,
            [
                "cn=alice,ou=people,dc=example,dc=com",
                "ou=links,dc=example,dc=com",
            ],
        )

    def test_dangling(self):
        self.links.addChild("cn=gone", self._alias("cn=nobody"))
        d = self.links.search(derefAliases=pureldap.LDAP_DEREF_derefAlways)
        self.failureResultOf(d, ldaperrors.LDAPAliasProblem)

    def test_loop(self):
        self.root.addChild("cn=a", self._alias("cn=b"))
        b = self.root.addChild("cn=b", self._alias("cn=a"))
        d = b.search(derefAliases=pureldap.LDAP_DEREF_derefFindingBaseObj)
        self.failureResultOf(d, ldaperrors.LDAPAliasProblem)
