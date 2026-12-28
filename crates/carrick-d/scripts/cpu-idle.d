/* Question: which CPUs are idle? */
profile:::profile-99
/pid == 0/
{
    @idle[cpu] = count();
}
