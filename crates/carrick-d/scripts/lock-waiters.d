/* Question: who waits for the kernel's one lock, by caller? */
lock:::waits
{
    @waiters[lock, caller_place] = count();
}
