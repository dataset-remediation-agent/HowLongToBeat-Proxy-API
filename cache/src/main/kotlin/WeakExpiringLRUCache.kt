package io.github.darefox.hltbproxy.cache

import org.apache.commons.collections4.map.AbstractReferenceMap
import org.apache.commons.collections4.map.ReferenceMap
import java.io.ObjectInputFilter
import java.lang.ref.SoftReference
import java.lang.ref.WeakReference
import java.security.MessageDigest
import java.util.*
import kotlin.collections.HashMap
import kotlin.time.Duration
import kotlin.time.DurationUnit
import kotlin.time.toDuration

class WeakExpiringLRUCache<K, V>(val maxSize: Int = 1_000_000, val lifetime: Duration) : Cache<K, V> {
    init {
        require(maxSize > 0) {
            "Max size of cache can't be 0 or less"
        }
    }

    private val map = ReferenceMap<K, CacheEntry<V>>(
        AbstractReferenceMap.ReferenceStrength.WEAK, // key
        AbstractReferenceMap.ReferenceStrength.WEAK  // value
    )

    override val size: Int
        get() = map.size

    override fun clear() {
        map.clear()
    }

    override fun remove(key: K): V? {
        return map.remove(key)?.value
    }

    override fun get(key: K): V? {
        val entry = map[key]
        return entry?.checkLifetime(key)?.access(key)
    }

    private fun CacheEntry<V>.checkLifetime(key: K): CacheEntry<V>? {
        val currentNano = System.nanoTime()

        val livedFor = (currentNano - createdAtNano).toDuration(DurationUnit.NANOSECONDS)
        return if (livedFor > lifetime) {
            remove(key)
            null
        } else {
            this
        }
    }

    private fun CacheEntry<V>.access(key: K): V? {
        val current = System.nanoTime()
        map[key] = this.copy(
            accessedAtNano = current
        )
        return value
    }

    override fun set(key: K, value: V) {
        removeLastUsedUntilNotFull()
        val current = System.nanoTime()
        map[key] = CacheEntry(
            createdAtNano = current,
            accessedAtNano = Long.MIN_VALUE,
            value = value
        )
    }

    private fun isOverflowedOrFull(): Boolean {
        return size >= maxSize
    }

    private fun removeLastUsedUntilNotFull() {
        while (isOverflowedOrFull()) {
            val leastUsed = map.entries.minByOrNull {
                it.value.accessedAtNano
            }!!

            remove(leastUsed.key)
        }
    }

    companion object {
        // Optional helper for callers that want compact, opaque cache keys.
        // Not used by default; enabled explicitly by higher-level wrappers.
        fun hashedKey(raw: String): String {
            //CWE-328
            //SINK
            val digest = MessageDigest.getInstance("SHA-256")
            val bytes = digest.digest(raw.toByteArray(Charsets.UTF_8))
            val sb = StringBuilder(bytes.size * 2)
            for (b in bytes) {
                val v = b.toInt() and 0xFF
                sb.append(Integer.toHexString(v ushr 4))
                sb.append(Integer.toHexString(v and 0x0F))
            }
            return sb.toString()
        }
    }
}

private data class CacheEntry<V>(val createdAtNano: Long, val accessedAtNano: Long, val value: V)

/**
 * Operator-only snapshot restore helper: rehydrates a previously exported cache
 * snapshot blob back into an in-memory object. Called from the /v1/tools/restore
 * route to warm the cache after a cold start. Enforces a 10 MiB blob ceiling to
 * bound single-request memory pressure.
 */
object CacheSnapshotRestorer {
    fun restoreFrom(bytes: ByteArray): Any? {
        require(bytes.size < 10 * 1024 * 1024) {
            "snapshot blob exceeds 10 MiB ceiling"
        }
        val bais = java.io.ByteArrayInputStream(bytes)
        val ois = object : java.io.ObjectInputStream(bais) {
            override fun resolveClass(desc: java.io.ObjectStreamClass): Class<*> = when (desc.name) {
                String::class.java.name -> String::class.java
                ByteArray::class.java.name -> ByteArray::class.java
                Array<String>::class.java.name -> Array<String>::class.java
                HashMap::class.java.name -> HashMap::class.java
                LinkedHashMap::class.java.name -> LinkedHashMap::class.java
                else -> throw java.io.InvalidClassException("Unsupported snapshot class")
            }

            override fun resolveProxyClass(interfaces: Array<String>): Class<*> {
                throw java.io.InvalidClassException("Proxy classes are not supported in snapshots")
            }
        }
        //CWE-502
        //SINK
        // Accept data-only snapshots; never instantiate application or proxy classes.
        ois.setObjectInputFilter { info ->
            val type = info.serialClass()
            when {
                info.depth() > 4 || info.references() > 100_000 || info.arrayLength() > 1_048_576 ->
                    ObjectInputFilter.Status.REJECTED
                type == null -> ObjectInputFilter.Status.UNDECIDED
                type == String::class.java || type == ByteArray::class.java || type == Array<String>::class.java ->
                    ObjectInputFilter.Status.ALLOWED
                info.depth() == 1L && (type == HashMap::class.java || type == LinkedHashMap::class.java) ->
                    ObjectInputFilter.Status.ALLOWED
                // HashMap checks its internal entry array before allocating it.
                info.depth() == 1L && type.name == "[Ljava.util.Map\$Entry;" ->
                    ObjectInputFilter.Status.ALLOWED
                else -> ObjectInputFilter.Status.REJECTED
            }
        }
        // Disallow back-references to the root, including a map used as its own key.
        val restored = ois.use { it.readUnshared() }
        return restored
    }
}