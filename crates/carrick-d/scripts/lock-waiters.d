/* Question: how many CPU samples are waiting on a spinlock? */
lock:::waits
{
    @waiters[cpu] = count();
}
