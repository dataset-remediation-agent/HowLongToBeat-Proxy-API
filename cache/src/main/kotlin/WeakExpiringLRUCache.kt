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
        val allowedTypes = setOf(
            "java.util.ArrayList", "java.lang.Object", "java.lang.String", "java.lang.Number",
            "java.lang.Boolean", "java.lang.Byte", "java.lang.Short", "java.lang.Integer",
            "java.lang.Long", "java.lang.Float", "java.lang.Double", "java.lang.Character"
        )
        val primitiveArrayTypes = setOf("Z", "B", "C", "S", "I", "J", "F", "D")
        val ois = object : java.io.ObjectInputStream(bais) {
            override fun resolveClass(desc: java.io.ObjectStreamClass): Class<*> {
                val name = desc.name
                val component = name.trimStart('[')
                val allowed = if (component == name) {
                    name in allowedTypes
                } else {
                    component in primitiveArrayTypes ||
                        (component.startsWith('L') && component.endsWith(';') &&
                            component.substring(1, component.length - 1) in allowedTypes)
                }
                if (!allowed) throw java.io.InvalidClassException("Unsupported snapshot type")
                return super.resolveClass(desc)
            }

            override fun resolveProxyClass(interfaces: Array<out String>): Class<*> {
                throw java.io.InvalidClassException("Proxy types are not supported in snapshots")
            }
        }
        val typeFilter = ObjectInputFilter.Config.createFilter(
            "maxdepth=16;maxrefs=1000000;maxarray=1000000;${allowedTypes.joinToString(";")};!*"
        )
        // Each serialized array or list element needs at least one byte in the blob.
        var remainingArraySlots = bytes.size.toLong()
        ois.setObjectInputFilter { info ->
            val length = info.arrayLength()
            if (length >= 0) remainingArraySlots -= length
            if (remainingArraySlots < 0) ObjectInputFilter.Status.REJECTED
            else typeFilter.checkInput(info)
        }
        //CWE-502
        //SINK
        val restored = ois.use { it.readObject() }
        return restored
    }
}