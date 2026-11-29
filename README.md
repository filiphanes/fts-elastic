# fts-elastic
fts-elastic is a [Dovecot full-text search](https://doc.dovecot.org/configuration_manual/fts/) indexing plugin that uses [ElasticSearch](https://www.elastic.co/) or [OpenSearch](https://opensearch.org/) as a backend.

Dovecot communicates to the search backend using HTTP/JSON queries. It supports automatic indexing and searching of e-mail.

[![Packaging status](https://repology.org/badge/vertical-allrepos/dovecot-fts-elastic.svg)](https://repology.org/project/dovecot-fts-elastic/versions)

## Requirements
* Dovecot 2.3.x — the plugin is a loadable module and must be built against the same Dovecot minor series that will load it:
  * Debian 11 (bullseye): Dovecot 2.3.13
  * Debian 12 (bookworm): Dovecot 2.3.19
* JSON-C
* ElasticSearch 6, 7, 8 or OpenSearch 1, 2, 3
* Autoconf 2.53+ (only for building from source)

## Installation on Debian 11 / Debian 12

### Option A: .deb package (recommended)
Prebuilt packages or the `build-deb.sh` script produce one package per distribution, e.g. `dovecot-elastic_0.1.0+bullseye_amd64.deb` and `dovecot-elastic_0.1.0+bookworm_amd64.deb`. The package pins its `dovecot-core` dependency to the Dovecot series it was built against, so install it with apt:

    # apt install ./dovecot-elastic_0.1.0+bullseye_amd64.deb   # Debian 11
    # apt install ./dovecot-elastic_0.1.0+bookworm_amd64.deb   # Debian 12

This installs the plugin as `/usr/lib/dovecot/lib21_fts_elastic_plugin.so` with a symlink in `/usr/lib/dovecot/modules/`, so it is picked up automatically.

To build the packages yourself (needs Docker; produces one .deb per distribution in `dist/`):

    ./build-deb.sh            # builds for bullseye and bookworm
    ./build-deb.sh bullseye   # or just one
    ls dist/

### Option B: copying the .so file
You can also install the plugin by copying the bare module, e.g. from `dist/lib21_fts_elastic_plugin.so.bullseye.amd64`:

    install -m 0755 lib21_fts_elastic_plugin.so.bullseye.amd64 /usr/lib/dovecot/lib21_fts_elastic_plugin.so
    ln -s /usr/lib/dovecot/lib21_fts_elastic_plugin.so /usr/lib/dovecot/modules/lib21_fts_elastic_plugin.so

This only works when the module was built for the same Dovecot minor series as the installed Dovecot and for the same architecture — Dovecot checks the module ABI at load time and refuses to load mismatched modules (`Module is for different ABI version ...`). Use the file matching your distribution (`.bullseye.` for Debian 11, `.bookworm.` for Debian 12) and architecture (`.amd64`/`.arm64`), or rebuild from source against your exact `dovecot-dev`.

### Configuration
Create an index (this works for both Elasticsearch 7.x and OpenSearch; on Elasticsearch 6.x use `elastic6-schema.json` instead):

	curl -X PUT "http://elasticIP:9200/m?pretty" -H 'Content-Type: application/json' -d "@elastic7-schema.json"

Create /etc/dovecot/conf.d/90-fts.conf with content:

	mail_plugins = $mail_plugins fts fts_elastic

	plugin {
	  fts = elastic
	  fts_elastic = debug url=http://localhost:9200/m/ bulk_size=5000000 refresh=fts rawlog_dir=/var/log/fts-elastic/

	  # no indexes new emails when user make search
	  # yes indexes every email when delivered
	  fts_autoindex = no
	  fts_autoindex_exclude = \Junk
	  fts_autoindex_exclude2 = \Trash
	}

and (re)start dovecot:

    dovecot stop; dovecot

* url=\<elasticsearch/opensearch url\> Required URL with index name, must end with slash /. Basic auth and TLS can be given in the URL: `url=https://user:password@localhost:9200/m/`
* bulk_size=\<positive integer\> How large bulk requests we want to send in bytes (default=5000000)
* refresh={fts,update,never} When you want to [refresh the index](https://opensearch.org/docs/latest/api-reference/index-apis/refresh/) so new emails will be searchable
  * fts: when dovecot fts plugin calls it (typically before search)
  * update: after each bulk update using `?refresh=true` query param (not effective when combined with fts_autoindex=yes)
  * never: leave it to the backend, indexed emails may not be searchable immediately
* debug Enables HTTP debugging
* rawlog_dir is directory where HTTP communication with the backend server is written (useful for debugging plugin or schema)

## OpenSearch notes
The plugin speaks the Elasticsearch 7 compatible REST API, which OpenSearch (a fork of Elasticsearch 7.10) fully supports: `_bulk`, `_search`, `_refresh`, `_delete_by_query` and the scroll API all work unchanged, and `elastic7-schema.json` applies cleanly to OpenSearch 1.x/2.x/3.x.

Things to watch for:
* **Security plugin**: the default OpenSearch 2.x/3.x distribution enables its security plugin with HTTPS on port 9200 and a demo CA. Put credentials in the url (`url=https://admin:admin@localhost:9200/m/`) and make Dovecot trust the CA by pointing `ssl_client_ca_file` (and/or `ssl_client_ca_dir`) at it in dovecot.conf, or disable the demo security configuration for testing.
* **Scroll API**: used by `doveadm fts rescan`; still supported by OpenSearch (albeit deprecated upstream in favor of search_after/PIT).

## ElasticSearch index
This plugin stores all message in one index. You can use [sharding](https://www.elastic.co/guide/en/elasticsearch/reference/current/scalability.html) to support large numbers of users. Since it uses [routing key](https://www.elastic.co/guide/en/elasticsearch/reference/current/mapping-routing-field.html), updates and searches are accessing only one shard.
_id is in the form "_id":"uid/mbox-guid/user@domain", example: "_id":"3/f40efa2f8f44ad54424000006e8130ae/filip.hanes@example.com"

You can setup [index mapping](https://www.elastic.co/guide/en/elasticsearch/reference/current/mapping.html) on Elasticsearch 6.x with command

	curl -X PUT "http://elasticIP:9200/m?pretty" -H 'Content-Type: application/json' -d "@elastic6-schema.json"

on Elasticsearch 7.x and OpenSearch there is different date format parser, you need to use different schema:

	curl -X PUT "http://elasticIP:9200/m?pretty" -H 'Content-Type: application/json' -d "@elastic7-schema.json"

Fields box and user needs to be [keyword fields](https://www.elastic.co/guide/en/elasticsearch/reference/current/keyword.html), as you can see in file `elastic-schema.json`.
In our schema there is [_source](https://www.elastic.co/guide/en/elasticsearch/reference/current/mapping-source-field.html) enabled because we don't see much storage savings when _source is disabled and elastic documentation doesn't recommend it either.
This plugin doesn't use _source. It explicitly disables it in response queries, but you can use it for better management and insight to indexed emails or when you want to use elastic for other than dovecot fts (analysis, spammers detection, ...).
In case of [elastic reindexing](https://www.elastic.co/guide/en/elasticsearch/reference/current/docs-reindex.html) _source will be needed.

Any time you can reindex users mailbox with doveadm commands;

```sh
doveadm fts rescan -u user@example.com
doveadm index -u user@domain -q '*'
```

An example of pushed document:
```json
{
  "user": "filip.hanes@example.com",
  "box": "f40efa2f8f44ad54424000006e8130ae",
  "uid": 3,
  "date": "Thu, 08 Jan 2015 00:20:05 +0000",
  "from": "josh <josh@localhost.localdomain>",
  "sender": "Filip Hanes",
  "to": "<filip.hanes@example.com>",
  "cc": "User <user@example.com>",
  "bcc": "\"Test User\" <test@example.com>",
  "subject": "Test #3",
  "message-id": "<20150107132005.07DA3140314@example.com>",
  "body": "This is the body of test #3.\n"
}
```

An example search:

```sh
curl -X POST "http://elasticIP:9200/m/_search?pretty" -H 'Content-Type: application/json' -d '
{
  "query": {
    "bool": {
      "filter": [
        {"term": {"user": "filip.hanes@example.com"}},
        {"term": {"box": "f40efa2f8f44ad54424000006e8130ae"}}
      ],
      "must": [
        {
          "multi_match": {
            "query": "test",
            "operator": "and",
            "fields": ["from","to","cc","bcc","sender","subject","body"]
          }
        }
      ]
    }
  },
  "size": 100
}
'
```

## Compiling from source
You can provide the path to your source tree by passing --with-dovecot= to ./configure.

Install dependencies

    # sudo apt install dovecot
    sudo apt install gcc make libjson-c-dev dovecot-dev

An example build may look like:

    ./autogen.sh
    ./configure --with-dovecot=/usr/lib/dovecot/
    make
    sudo make install
    sudo ln -s /usr/lib/dovecot/lib21_fts_elastic_plugin.so /usr/lib/dovecot/modules/lib21_fts_elastic_plugin.so

The `make install` target installs into the libdir reported by dovecot-config; the symlink makes Dovecot load the plugin from its module directory. Build on the oldest/target distribution you intend to run on — a module built against Dovecot 2.3.13 loads on any Dovecot with the same ABI series, but not vice versa.

## TODO
* user/mbox_guid parametrized url i.e.: url=http://127.0.0.1/m-%u/ would use index http://127.0.0.1/m-filip.hanes@example.com/
* Multiple mailbox lookup (for clients that call lookup_multi; need to find one)
* Optimisation (if any)

## Thanks
This plugin borrows heavily from dovecot itself particularly for the automatic detection of dovecont-config (see m4/dovecot.m4). The fts-solr and fts-squat plugins were also used as reference material for understanding the Dovecot FTS API.
FTS-lucene was used as reference for implementing proper rescan.
