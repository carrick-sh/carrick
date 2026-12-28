/* Question: who waits for the kernel's one lock, by caller? */
profile:::profile-99
/func(arg0) == "wait"/
{
    @waiters[stack()] = count();
}
